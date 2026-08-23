"""Reference chatbot server demonstrating orchestration-visible chat.

Uses Server-Sent Events to stream every routing decision (classification,
tier selection, model call, fallback) so the browser can display the
runtime's decisions alongside the model's reply.

This example is fork-and-adapt material, not part of the deeprak public API.
See ADR-005 in docs/design-decisions/ for the architectural rationale.
"""

from __future__ import annotations

import json
import os
import time
import re
import asyncio
from collections.abc import AsyncGenerator
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from deeprak.delegate import LiteLLMAdapter, ModelTier, TaskClassifier, TaskType, TierConfig

# Import your Kali tools
from tools.kali_tools import run_command, nmap_scan, gobuster_dir
from tools.safety_config import is_command_safe


# --- Conversation Memory ---
conversation_store: dict[str, list[dict[str, str]]] = {}

def get_conversation_history(session_id: str) -> list[dict[str, str]]:
    """Get conversation history for a session, or create new."""
    if session_id not in conversation_store:
        system_prompt = """You are a cybersecurity AI assistant. You can use tools to help with security tasks.
If you need to perform a security action, respond with a JSON object in this format:
{"tool": "tool_name", "arguments": {"arg1": "value1", "arg2": "value2"}}

Available tools:
- nmap_scan: {"target": "IP or hostname", "options": "nmap flags (default: -sV)"}
- gobuster_dir: {"url": "http://target.com", "wordlist": "path to wordlist (default: /usr/share/wordlists/dirb/common.txt)"}
- run_command: {"command": "one approved command without shell pipes, redirects, or chaining"}

After receiving a tool result, continue with another tool call when more evidence is needed.
Do not use shell pipelines such as `| head`; command output is limited automatically.

If you don't need a tool, respond with a normal text message explaining your reasoning or giving advice.

IMPORTANT: Remember the target IP, services found, and all previous context from the conversation."""
        
        conversation_store[session_id] = [
            {"role": "system", "content": system_prompt}
        ]
    
    return conversation_store[session_id]

def update_conversation(session_id: str, role: str, content: str):
    """Add a message to the conversation history."""
    history = get_conversation_history(session_id)
    history.append({"role": role, "content": content})
    
    # Limit history to prevent context overflow (system + last 10 exchanges)
    if len(history) > 21:  # 1 system + 10 user + 10 assistant
        conversation_store[session_id] = [history[0]] + history[-20:]

def _split_models(env_var: str) -> list[str]:
    raw = os.environ.get(env_var, "")
    return [m.strip() for m in raw.split(",") if m.strip()]


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(
            f"Missing required environment variable: {name}. "
            "See examples/chatbot/README.md for setup."
        )
    return value


def execute_tool(tool_name: str, arguments: dict) -> str:
    """A simple router for the agent to call your tools."""
    if tool_name == "nmap_scan":
        print(f"[INFO] Executing nmap scan on {arguments.get('target')}")
        return nmap_scan(target=arguments.get("target"), options=arguments.get("options", "-sV"))
    elif tool_name == "gobuster_dir":
        print(f"[INFO] Executing gobuster on {arguments.get('url')}")
        return gobuster_dir(url=arguments.get("url"), wordlist=arguments.get("wordlist", "/usr/share/wordlists/dirb/common.txt"))
    elif tool_name == "run_command":
        command = arguments.get("command", "")
        if not is_command_safe(command):
            return f"Error: Command '{command}' blocked by safety policy."
        print(f"[INFO] Auto-approved: '{command}'")
        return run_command(command=command)
    else:
        return f"Error: Tool '{tool_name}' not found."


def _parse_tool_call(response_text: str) -> tuple[str | None, dict | None]:
    """Aggressively parse tool calls from various response formats."""
    patterns = [
        r'\{[^{}]*"tool"[^{}]*"arguments"[^{}]*\}',
        r'```(?:json)?\s*(\{.*?\})\s*```',
        r'"tool"\s*:\s*"([^"]+)"\s*,\s*"arguments"\s*:\s*(\{[^}]+\})',
        r'\{[^{}]*"tool"\s*:\s*"([^"]+)"[^{}]*"arguments"\s*:\s*\{([^}]+)\}\s*\}',
    ]
    
    for pattern in patterns:
        matches = re.findall(pattern, response_text, re.DOTALL)
        if matches:
            for match in matches:
                try:
                    if isinstance(match, tuple):
                        json_str = f'{{"tool":"{match[0]}","arguments":{{{match[1]}}}}}'
                    else:
                        json_str = match if isinstance(match, str) else match[0]
                    
                    data = json.loads(json_str)
                    if isinstance(data, dict) and "tool" in data:
                        tool_name = data.get("tool")
                        arguments = data.get("arguments", {})
                        if tool_name in ["nmap_scan", "gobuster_dir", "run_command"]:
                            return tool_name, arguments
                except (json.JSONDecodeError, TypeError, IndexError) as e:
                    print(f"[DEBUG] Parse attempt failed: {e}")
                    continue
    
    tool_match = re.search(r'(nmap_scan|gobuster_dir|run_command)\s*(?:tool)?\s*(?:with|on|target)?\s*"?([^"\s]+)"?', response_text, re.IGNORECASE)
    if tool_match:
        tool_name = tool_match.group(1).lower()
        target = tool_match.group(2)
        if tool_name in ["nmap_scan", "gobuster_dir", "run_command"]:
            return tool_name, {"target": target, "options": "-sV" if tool_name == "nmap_scan" else ""}
    
    return None, None


# --- Configuration ---
GATEWAY_URL: str = _require_env("DEEPRAK_GATEWAY_URL")
API_KEY: str = _require_env("DEEPRAK_API_KEY")
GATEWAY_PATH: str = os.environ.get("DEEPRAK_GATEWAY_PATH", "/v1/chat/completions")

_MODELS_SMALL = _split_models("DEEPRAK_MODEL_SMALL")
_MODELS_STANDARD = _split_models("DEEPRAK_MODEL_STANDARD")
_MODELS_PREMIUM = _split_models("DEEPRAK_MODEL_PREMIUM")

if not (_MODELS_SMALL and _MODELS_STANDARD and _MODELS_PREMIUM):
    raise RuntimeError(
        "Missing required environment variables: "
        "DEEPRAK_MODEL_SMALL / DEEPRAK_MODEL_STANDARD / DEEPRAK_MODEL_PREMIUM "
        "must each list at least one model ID."
    )

TIER_CONFIGS: dict[ModelTier, TierConfig] = {
    ModelTier.SMALL: TierConfig(tier=ModelTier.SMALL, models=_MODELS_SMALL),
    ModelTier.STANDARD: TierConfig(tier=ModelTier.STANDARD, models=_MODELS_STANDARD),
    ModelTier.PREMIUM: TierConfig(tier=ModelTier.PREMIUM, models=_MODELS_PREMIUM),
}

HOST: str = os.environ.get("DEEPRAK_HOST", "127.0.0.1")
PORT: int = int(os.environ.get("DEEPRAK_PORT", "8000"))

classifier = TaskClassifier()

# --- Create adapter WITHOUT timeout parameter ---
adapter = LiteLLMAdapter(
    base_url=GATEWAY_URL,
    api_key=API_KEY,
    chat_completions_path=GATEWAY_PATH,
)

# --- FastAPI App Setup ---
app = FastAPI(title="DeepRak Chatbot Example")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(os.path.join(_STATIC_DIR, "index.html"))


class ChatRequest(BaseModel):
    message: str
    tier_override: str | None = None
    session_id: str | None = "default"  # Add session_id for conversation memory


# --- Helper Functions ---
def _sse(payload: dict[str, Any]) -> str:
    return f"data: {json.dumps(payload)}\n\n"


def _step(name: str, detail: dict[str, Any]) -> str:
    return _sse({"type": "step", "name": name, "detail": detail})


def _resolve_tier(task_type: TaskType, override: str | None) -> tuple[ModelTier, str]:
    if override:
        try:
            tier = ModelTier.from_string(override)
            return tier, f"user override = {tier.name.lower()}"
        except ValueError:
            pass
    recommended = TaskType.recommended_tier(task_type)
    return recommended, f"task_type={task_type.value} -> {recommended.name.lower()}"


def _is_retryable(exc: Exception) -> bool:
    if isinstance(exc, httpx.TimeoutException):
        return True
    if isinstance(exc, httpx.ConnectError):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code in {500, 502, 503, 504}
    return False


def _extract_text_and_usage(raw: dict[str, Any]) -> tuple[str, int, int]:
    choices = raw.get("choices") or []
    content = ""
    if choices and isinstance(choices[0], dict):
        message = choices[0].get("message") or {}
        if isinstance(message, dict):
            content = str(message.get("content", ""))

    usage = raw.get("usage") or {}
    prompt_tokens = int(usage.get("prompt_tokens", 0) or 0) if isinstance(usage, dict) else 0
    completion_tokens = (
        int(usage.get("completion_tokens", 0) or 0) if isinstance(usage, dict) else 0
    )
    return content, prompt_tokens, completion_tokens


def summarize_scan_result(raw_output: str) -> str:
    """Extract key information from scan output to reduce token usage."""
    lines = raw_output.split('\n')
    important = []
    
    for line in lines:
        if any(key in line.lower() for key in ['port', 'open', 'tcp', 'http', 'ssh', 'service', 'version', 'nmap']):
            important.append(line)
    
    if len(important) > 50:
        important = important[:50]
        important.append("... [truncated for performance]")
    
    return '\n'.join(important) if important else raw_output[:5000]


# --- Main Chat Stream ---
async def _chat_stream(req: ChatRequest) -> AsyncGenerator[str, None]:
    task_type, confidence = classifier.classify_with_confidence(req.message)
    yield _step("classifier", {"task_type": task_type.value, "confidence": confidence})

    tier, reason = _resolve_tier(task_type, req.tier_override)
    yield _step("tier_selected", {"tier": tier.name.lower(), "reason": reason})

    tier_config = TIER_CONFIGS[tier]
    models = [tier_config.primary_model(), *tier_config.fallback_models()]
    
    # Get session ID (use default if not provided)
    session_id = req.session_id if req.session_id else "default"
    
    # Get conversation history
    messages = get_conversation_history(session_id)
    
    # Add the new user message
    messages.append({"role": "user", "content": req.message})
    
    # Also add to history for tracking
    update_conversation(session_id, "user", req.message)

    previous_model: str | None = None
    last_exc: Exception | None = None

    for attempt_index, model_id in enumerate(models, start=1):
        if previous_model is not None:
            yield _step("fallback_used", {"failed_model": previous_model, "fallback_model": model_id})

        yield _step("model_call_start", {"model": model_id, "attempt": attempt_index})

        t0 = time.monotonic()
        try:
            raw = await adapter.acomplete(
                model=model_id,
                messages=messages,
                max_tokens=tier_config.max_tokens,
                temperature=tier_config.temperature,
            )
        except Exception as exc:
            if _is_retryable(exc):
                previous_model = model_id
                last_exc = exc
                continue
            yield _sse({"type": "error", "message": f"{type(exc).__name__}: {exc}"})
            return

        latency_ms = int((time.monotonic() - t0) * 1000)
        content, prompt_tokens, completion_tokens = _extract_text_and_usage(raw)

        # Save assistant response to conversation history
        update_conversation(session_id, "assistant", content)

        yield _step(
            "model_call_done",
            {
                "model": model_id,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "latency_ms": latency_ms,
                "attempts": attempt_index,
            },
        )

        print(f"\n[DEBUG] === FULL RESPONSE CONTENT ===")
        print(repr(content))
        print("[DEBUG] ==============================\n")

        tool_name, tool_args = _parse_tool_call(content)
        print(f"[DEBUG] Parsed tool: {tool_name}, Args: {tool_args}")

        if tool_name and tool_args:
            yield _step("tool_execution", {"tool": tool_name, "arguments": tool_args})
            
            tool_result = execute_tool(tool_name, tool_args)
            
            # Save tool result to history
            update_conversation(session_id, "user", f"Tool execution result: {tool_result[:2000]}...")
            
            if tool_name in ["nmap_scan", "gobuster_dir"]:
                tool_result = summarize_scan_result(tool_result)
            
            yield _step("tool_result", {"tool": tool_name, "result": tool_result[:500] + ("..." if len(tool_result) > 500 else "")})
            
            messages.append({"role": "assistant", "content": content})
            messages.append({"role": "user", "content": f"Tool execution result: {tool_result}\n\nPlease provide a concise summary of the key findings."})
            
            # Final response with retry logic
            try:
                final_raw = None
                for attempt in range(8):
                    try:
                        final_raw = await adapter.acomplete(
                            model=model_id,
                            messages=messages,
                            max_tokens=tier_config.max_tokens,
                            temperature=tier_config.temperature,
                        )
                        break
                    except (httpx.TimeoutException, httpx.ConnectError) as e:
                        print(f"[WARN] Attempt {attempt+1} failed: {e}")
                        if attempt == 7:
                            raise
                        await asyncio.sleep(2)
                    except Exception as e:
                        print(f"[WARN] Unexpected error in attempt {attempt+1}: {e}")
                        if attempt == 7:
                            raise
                        await asyncio.sleep(2)
                
                final_content, _, _ = _extract_text_and_usage(final_raw)

                # Continue bounded tool-use turns when the model requests a
                # follow-up instead of stopping after the first tool result.
                next_tool, next_args = _parse_tool_call(final_content)
                if next_tool and next_args and attempt < 5:
                    yield _step(
                        "tool_execution",
                        {"tool": next_tool, "arguments": next_args, "round": attempt + 1},
                    )
                    next_result = execute_tool(next_tool, next_args)
                    if next_tool in ["nmap_scan", "gobuster_dir"]:
                        next_result = summarize_scan_result(next_result)
                    update_conversation(
                        session_id,
                        "user",
                        f"Tool execution result: {next_result[:2000]}...",
                    )
                    yield _step(
                        "tool_result",
                        {
                            "tool": next_tool,
                            "result": next_result[:500]
                            + ("..." if len(next_result) > 500 else ""),
                            "round": attempt + 1,
                        },
                    )
                    messages.append({"role": "assistant", "content": final_content})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"Tool execution result: {next_result}\n\n"
                                "Continue investigating if needed. Use another approved "
                                "tool call without shell pipes or chaining, otherwise "
                                "summarize the key findings."
                            ),
                        }
                    )
                    continue
                
                # Save final response to history
                update_conversation(session_id, "assistant", final_content)
                
                yield _sse(
                    {
                        "type": "response",
                        "content": final_content,
                        "model": model_id,
                        "tier": tier.name.lower(),
                        "task_type": task_type.value,
                        "prompt_tokens": prompt_tokens,
                        "completion_tokens": completion_tokens,
                        "latency_ms": latency_ms,
                        "attempts": attempt_index,
                        "tool_used": tool_name,
                    }
                )
                return
            except Exception as e:
                yield _sse({"type": "error", "message": f"Error processing tool result: {e}"})
                return
        
        yield _sse(
            {
                "type": "response",
                "content": content,
                "model": model_id,
                "tier": tier.name.lower(),
                "task_type": task_type.value,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "latency_ms": latency_ms,
                "attempts": attempt_index,
            }
        )
        return

    yield _sse(
        {
            "type": "error",
            "message": (
                f"All {len(models)} model(s) in tier {tier.name.lower()} failed."
                + (f" Last error: {type(last_exc).__name__}: {last_exc}" if last_exc else "")
            ),
        }
    )


# --- FastAPI Endpoints ---
@app.post("/chat")
async def chat(req: ChatRequest) -> StreamingResponse:
    return StreamingResponse(
        _chat_stream(req),
        media_type="text/event-stream",
        headers={
            "X-Accel-Buffering": "no",
            "Cache-Control": "no-cache",
        },
    )


@app.on_event("shutdown")
async def _close_adapter() -> None:
    await adapter.aclose()


if __name__ == "__main__":
    uvicorn.run(
        "server:app",
        host=HOST,
        port=PORT,
        reload=False,
        log_level="info",
    )
