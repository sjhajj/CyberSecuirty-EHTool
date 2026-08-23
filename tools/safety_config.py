# Safety configuration for tool execution

# Keep this list limited to common assessment and diagnostic tools. Commands
# that write files, change system state, or provide a general-purpose shell
# are intentionally excluded.
ALLOWED_COMMANDS = {
    # Network and host discovery
    "nmap",
    "ping",
    "arp",
    "ip",
    "ss",
    "route",
    "traceroute",
    "tracepath",
    # DNS and registration lookups
    "whois",
    "dig",
    "host",
    "nslookup",
    # HTTP and web enumeration
    "curl",
    "wget",
    "gobuster",
    "ffuf",
    "feroxbuster",
    "dirsearch",
    "nikto",
    "whatweb",
    "wafw00f",
    # Service and protocol enumeration
    "hydra",
    "enum4linux",
    "enum4linux-ng",
    "smbclient",
    "rpcclient",
    "ldapsearch",
    "snmpwalk",
    "sslscan",
    "searchsploit",
    # TCP clients commonly used for manual verification
    "ssh",
    "nc",
    "netcat",
}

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
    if not command or not command.strip():
        return False

    command_lower = command.lower()
    
    # Check against dangerous patterns
    for pattern in DANGEROUS_PATTERNS:
        if pattern in command_lower:
            return False
    
    # Reject shell composition. run_command uses shlex without a shell, but
    # rejecting these tokens here also keeps this policy safe if execution
    # changes in the future.
    shell_tokens = (";", "&&", "||", "|", ">", "<", "`", "$(", "\n")
    if any(token in command for token in shell_tokens):
        return False

    try:
        command_first_word = command_lower.split()[0]
    except IndexError:
        return False

    # Do not permit an absolute or relative path to disguise another binary.
    return "/" not in command_first_word and command_first_word in ALLOWED_COMMANDS
