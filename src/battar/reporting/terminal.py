"""M4: terminal rendering. No analysis, no subprocess, no execution.

Rendering consumes structured results; it never runs the target.
"""

from __future__ import annotations


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    GRAY = "\033[97m"
    MAGENTA = "\033[95m"
    BLOOD_RED = "\033[38;5;88m"
    DARK_BLUE = "\033[38;5;18m"


def _clear_screen():
    print("\033[2J\033[H", end="")


def banner(text):
    width = 70
    print(f"\n{C.BOLD}{C.CYAN}{'═' * width}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN} {text}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}{'═' * width}{C.RESET}")


def kv(key, value, color=C.RESET, key_width=22):
    print(f"  {C.BOLD}{C.GRAY}{key:<{key_width}}{C.RESET}{C.BOLD}{color}{value}{C.RESET}")


def note(text):
    print(f"  {C.BOLD}{C.GRAY}   └─ {text}{C.RESET}")


def remaining_note(remaining, limit):
    print(f"  {C.BOLD}{C.YELLOW}... {remaining} more not shown "
          f"(showing first {limit} — use --all to show everything, "
          f"or --limit N to change this){C.RESET}")


def entropy_bar(value, width=24):
    """Render a colored block-bar for an entropy value out of 8.0."""
    filled = max(0, min(width, round((value / 8.0) * width)))
    color = C.RED if value >= 7.2 else (C.YELLOW if value >= 6.5 else C.GREEN)
    bar = "█" * filled + "░" * (width - filled)
    return f"{C.BOLD}{color}[{bar}]{C.RESET}"


SEV_COLOR = {"CRITICAL": C.RED, "HIGH": C.RED, "MEDIUM": C.YELLOW, "LOW": C.RESET}


def badge(sev):
    """A small bracketed, colored severity badge, e.g. [CRITICAL]."""
    color = SEV_COLOR.get(sev, C.RESET)
    return f"{C.BOLD}{color}[{sev}]{C.RESET}"
