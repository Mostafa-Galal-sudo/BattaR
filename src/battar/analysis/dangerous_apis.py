"""M3: pure dangerous-API matching. No rendering, no I/O, no execution."""

from __future__ import annotations

# name (lowercase) -> (severity, note). Copied verbatim from battar.py.
DANGEROUS_FUNCS = {
    # Unix / libc
    "gets": ("CRITICAL", "No bounds checking at all — classic unbounded buffer overflow vector."),
    "strcpy": ("HIGH", "No bounds checking — can overflow the destination buffer."),
    "strcat": ("HIGH", "No bounds checking — can overflow the destination buffer."),
    "sprintf": ("HIGH", "No bounds checking on formatted output — buffer overflow risk."),
    "vsprintf": ("HIGH", "Same overflow risk as sprintf with a va_list argument."),
    "scanf": ("MEDIUM", "%s with no width limit can overflow the destination buffer."),
    "sscanf": ("MEDIUM", "Same risk as scanf when parsing untrusted input."),
    "system": ("HIGH", "Executes a shell command — command injection risk if input is attacker-controlled."),
    "popen": ("HIGH", "Spawns a shell — command injection risk."),
    "execve": ("MEDIUM", "Executes another program — check how argv/envp are built."),
    "execl": ("MEDIUM", "Executes another program — check how the args are built."),
    "execlp": ("MEDIUM", "Executes another program — check how the args are built."),
    "execv": ("MEDIUM", "Executes another program — check how argv is built."),
    "execvp": ("MEDIUM", "Executes another program — check how argv is built."),
    "memcpy": ("LOW", "Bounded copy, but a wrong/unchecked length argument can still overflow."),
    "strncpy": ("LOW", "Bounded, but doesn't guarantee null-termination — check usage."),
    "alloca": ("MEDIUM", "Stack allocation with attacker-controlled size can blow the stack."),
    "printf": ("LOW", "If the format string is attacker-controlled → format string vulnerability."),
    "fprintf": ("LOW", "Same format-string risk as printf."),
    "syslog": ("LOW", "Format-string risk if the fmt argument is attacker-controlled."),
    "strtok": ("LOW", "Not thread-safe and has subtle shared-state bugs."),
    "realpath": ("LOW", "Older glibc versions could overflow a fixed-size buffer without a size arg."),
    # Windows / WinAPI
    "strcpya": ("HIGH", "No bounds checking — can overflow the destination buffer."),
    "strcpyw": ("HIGH", "No bounds checking — can overflow the destination buffer."),
    "lstrcpya": ("HIGH", "No bounds checking — can overflow the destination buffer."),
    "lstrcpyw": ("HIGH", "No bounds checking — can overflow the destination buffer."),
    "lstrcata": ("HIGH", "No bounds checking — can overflow the destination buffer."),
    "wsprintfa": ("HIGH", "No bounds checking on formatted output — buffer overflow risk."),
    "wsprintfw": ("HIGH", "No bounds checking on formatted output — buffer overflow risk."),
    "winexec": ("HIGH", "Executes a command line — command injection risk if input is attacker-controlled."),
    "shellexecutea": ("MEDIUM", "Launches a program/document — check how the path/args are built."),
    "shellexecutew": ("MEDIUM", "Launches a program/document — check how the path/args are built."),
    "createprocessa": ("MEDIUM", "Spawns a new process — check how the command line is built."),
    "createprocessw": ("MEDIUM", "Spawns a new process — check how the command line is built."),
    "virtualalloc": ("MEDIUM", "Allocates executable memory — common in shellcode loaders/injectors."),
    "writeprocessmemory": ("MEDIUM", "Writes into another process's memory — common in code-injection techniques."),
    "createremotethread": ("HIGH", "Runs code inside another process — classic process-injection primitive."),
    "loadlibrarya": ("LOW", "Dynamically loads a DLL — with GetProcAddress this can hide imports from static analysis."),
    "loadlibraryw": ("LOW", "Dynamically loads a DLL — with GetProcAddress this can hide imports from static analysis."),
    "getprocaddress": ("LOW", "Resolves function addresses at runtime — often used to evade static import analysis."),
}

# Sort order for severity.
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def normalize_api_name(raw: str) -> tuple[str, str]:
    """Split '@' version suffix; return (original_base, lower_key)."""
    base = raw.split("@")[0]
    return base, base.lower()


def match_dangerous(name_set):
    """Pure. name_set -> list[(severity, name, note)] sorted by severity.

    Duplicates collapse; matching is case-insensitive; a trailing `@VERSION`
    (e.g. `strcpy@GLIBC_2.2.5`) is stripped; unknown names are ignored;
    display name keeps original case.
    """
    found = []
    seen = set()
    for raw in name_set:
        base, key = normalize_api_name(raw)
        if key in DANGEROUS_FUNCS and key not in seen:
            sev, note_text = DANGEROUS_FUNCS[key]
            found.append((sev, base, note_text))
            seen.add(key)
    found.sort(key=lambda x: SEV_ORDER.get(x[0], 4))
    return found


def dangerous_summary(name_set):
    """Pure. (count, highest_severity)."""
    found = match_dangerous(name_set)
    top = min((f[0] for f in found), key=lambda s: SEV_ORDER.get(s, 4), default=None)
    return len(found), top
