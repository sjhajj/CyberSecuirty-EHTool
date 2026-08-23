import subprocess
import shlex
import datetime
import logging
import re
import ipaddress
import select
import time
from typing import Literal

_log = logging.getLogger(__name__)

# Configuration: timeouts per command type (seconds of NO OUTPUT received)
COMMAND_TIMEOUTS = {
    "nmap": 30,  # 30 seconds of no output activity
    "gobuster": 20,
    "default": 15,
}

# Nmap option whitelist for security
ALLOWED_NMAP_OPTIONS = {
    "-sS", "-sT", "-sU", "-sA", "-sW", "-sM", "-sn", "-sP",
    "-sV", "-sC", "-O", "-A", "-p", "-p-", "--top-ports", 
    "-oN", "-oX", "-oG", "-oA", "-v", "-vv", "-d", "-dd"
}

def _validate_target(target: str) -> bool:
    """Validate that target is a valid IP, CIDR, or hostname."""
    # Try IP address (including CIDR)
    try:
        if "/" in target:
            ipaddress.ip_network(target, strict=False)
        else:
            ipaddress.ip_address(target)
        return True
    except ValueError:
        pass
    
    # Try hostname (basic check)
    if re.match(r"^[a-zA-Z0-9.\-]+$", target):
        return True
    
    return False

def _validate_nmap_options(options: str) -> tuple[bool, str]:
    """Validate nmap options are whitelisted."""
    if not options or options.strip() == "":
        return True, ""
    
    opt_tokens = options.split()
    invalid = []
    
    for i, opt in enumerate(opt_tokens):
        # Allow option values (numbers after -p, etc.)
        if i > 0 and opt_tokens[i-1] in {"-p", "--top-ports"}:
            continue
        
        # Check if it's a known option
        if opt not in ALLOWED_NMAP_OPTIONS:
            invalid.append(opt)
    
    if invalid:
        return False, f"Disallowed nmap options: {', '.join(invalid)}"
    
    return True, ""

def run_command(
    command: str,
    max_output: int = 100000,
    idle_timeout: int | None = None,
    command_type: str = "default",
) -> str:
    """
    Execute a shell command with streaming output and idle-timeout handling.
    
    Args:
        command: Shell command to execute
        max_output: Maximum output size before truncation (bytes)
        idle_timeout: Seconds with no output before timeout. If None, uses COMMAND_TIMEOUTS[command_type]
        command_type: Type of command (for timeout selection)
    
    Returns:
        Command output or error message
    """
    timeout = idle_timeout or COMMAND_TIMEOUTS.get(command_type, COMMAND_TIMEOUTS["default"])
    
    try:
        args = shlex.split(command)
        _log.info(f"[EXEC] Starting: {command} (idle_timeout={timeout}s)")
        
        # Use Popen for streaming + timeout control
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,  # Line-buffered
        )
        
        output_lines = []
        total_chars = 0
        last_output_time = time.time()
        truncated = False
        
        try:
            while True:
                # Check if process has ended
                if proc.poll() is not None:
                    # Process finished, drain remaining output
                    stdout_remain, stderr_remain = proc.communicate(timeout=1)
                    if stdout_remain:
                        output_lines.extend(stdout_remain.splitlines())
                    if stderr_remain:
                        output_lines.extend(stderr_remain.splitlines())
                    break
                
                # Use select() to wait for output with timeout
                ready, _, _ = select.select([proc.stdout, proc.stderr], [], [], 1.0)
                
                if ready:
                    last_output_time = time.time()  # Reset idle timer
                    
                    for stream in ready:
                        line = stream.readline()
                        if line:
                            output_lines.append(line.rstrip("\n"))
                            total_chars += len(line)
                            
                            # Truncate if output gets too large
                            if total_chars > max_output:
                                truncated = True
                                break
                    
                    if truncated:
                        break
                else:
                    # No output received; check idle timeout
                    elapsed = time.time() - last_output_time
                    if elapsed > timeout:
                        _log.warning(f"[TIMEOUT] No output for {elapsed:.1f}s, terminating process")
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()
                        return f"[TIMEOUT] Command idle for {timeout}s, no output received. Partial output:\n" + "\n".join(output_lines[-50:])
        
        except KeyboardInterrupt:
            proc.terminate()
            raise
        
        final_output = "\n".join(output_lines)
        
        if truncated:
            final_output += "\n\n[OUTPUT TRUNCATED - Exceeded max_output limit]"
        
        if proc.returncode and proc.returncode != 0:
            _log.warning(f"[EXIT] Command exited with code {proc.returncode}")
        else:
            _log.info(f"[OK] Command completed successfully ({len(output_lines)} lines, {len(final_output)} chars)")
        
        return final_output if final_output else "Command executed successfully (no output)."
    
    except subprocess.TimeoutExpired:
        return f"Error: Command timed out after {timeout} seconds of inactivity."
    except Exception as e:
        _log.error(f"[ERROR] {type(e).__name__}: {str(e)}")
        return f"Error executing command: {str(e)}"

def nmap_scan(target: str, options: str = "-sV") -> str:
    """
    Execute nmap scan with input validation.
    
    Args:
        target: Target IP, CIDR, or hostname
        options: nmap options (whitelist-validated)
    
    Returns:
        nmap output or error message
    """
    # Validate target
    if not _validate_target(target):
        return f"Error: Invalid target format '{target}'. Use IP, CIDR, or hostname."
    
    # Validate options
    valid, msg = _validate_nmap_options(options)
    if not valid:
        return f"Error: {msg}"
    
    _log.info(f"[NMAP] Scan on {target} with options: {options}")
    return run_command(f"nmap {options} {target}", command_type="nmap", idle_timeout=60)

def gobuster_dir(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt") -> str:
    """
    Execute gobuster directory enumeration.
    
    Args:
        url: Target URL
        wordlist: Path to wordlist file
    
    Returns:
        gobuster output or error message
    """
    # Basic URL validation
    if not url.startswith(("http://", "https://")):
        return "Error: URL must start with http:// or https://"
    
    _log.info(f"[GOBUSTER] Scanning {url}")
    return run_command(f"gobuster dir -u {url} -w {wordlist}", command_type="gobuster", idle_timeout=45)

def log_action(action: str, command: str, result: str):
    """Log agent actions for review."""
    timestamp = datetime.datetime.now().isoformat()
    with open("agent_log.txt", "a") as f:
        f.write(f"{timestamp} | ACTION: {action}\n")
        f.write(f"{timestamp} | CMD: {command}\n")
        f.write(f"{timestamp} | RESULT: {result[:500]}...\n\n")
