import subprocess
import shlex
import datetime

def run_command(command: str, max_output: int = 50000) -> str:
    try:
        args = shlex.split(command)
        # Increase timeout from 60 to 120 seconds
        result = subprocess.run(args, capture_output=True, text=True, timeout=120)
        output = result.stdout + result.stderr
        
        # Truncate large outputs to prevent processing delays
        if len(output) > max_output:
            output = output[:max_output] + "\n\n[OUTPUT TRUNCATED - Too large for AI processing]"
        return output if output else "Command executed successfully (no output)."
    except subprocess.TimeoutExpired:
        return "Error: Command timed out after 120 seconds."
    except Exception as e:
        return f"Error executing command: {str(e)}"
    
def nmap_scan(target: str, options: str = "-sV") -> str:
    return run_command(f"nmap {options} {target}")

def gobuster_dir(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt") -> str:
    return run_command(f"gobuster dir -u {url} -w {wordlist}")

def log_action(action: str, command: str, result: str):
    """Log agent actions for review."""
    timestamp = datetime.datetime.now().isoformat()
    with open("agent_log.txt", "a") as f:
        f.write(f"{timestamp} | ACTION: {action}\n")
        f.write(f"{timestamp} | CMD: {command}\n")
        f.write(f"{timestamp} | RESULT: {result[:500]}...\n\n")
