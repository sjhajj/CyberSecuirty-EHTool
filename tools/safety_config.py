# Safety configuration for tool execution

ALLOWED_COMMANDS = [
    "nmap",
    "gobuster", 
    "hydra",
    "whois",
    "dig",
    "curl",
    "python3",
    "ping",
    "ssh",
    "nc",
    "netcat",
    "wget",
]

DANGEROUS_PATTERNS = [
    "rm -rf",
    "mkfs",
    "dd if=",
    "> /dev/sd",
    ":(){ :|:& };:",
    "chmod 777 /",
    "chown -R",
    "shutdown",
    "reboot",
]

def is_command_safe(command: str) -> bool:
    """
    Check if a command is safe to run.
    Returns True if safe, False otherwise.
    """
    command_lower = command.lower()
    
    # Check against dangerous patterns
    for pattern in DANGEROUS_PATTERNS:
        if pattern in command_lower:
            return False
    
    # Check if it starts with an allowed command
    command_first_word = command_lower.split()[0] if command_lower.split() else ""
    return command_first_word in ALLOWED_COMMANDS
