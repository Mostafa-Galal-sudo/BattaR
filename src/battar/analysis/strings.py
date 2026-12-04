"""M3: pure string analysis. No I/O beyond reading a byte stream, no execution.

``extract_strings`` reads the file (it is given a path) but runs nothing.
``find_interesting_strings`` is pure over already-extracted ``(offset, text)``.
"""

from __future__ import annotations

import re

# (tag, compiled regex) checked in order; first matching pattern per string wins.
INTERESTING_PATTERNS = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("CRYPTO_WALLET", re.compile(r"\b(0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,39})\b")),
    ("CREDENTIAL", re.compile(r"(?i)\b(password|passwd|pwd|api[_-]?key|secret|token|auth)\b\s*[:=]")),
    ("SHELL_CMD", re.compile(r"(?i)(powershell(\.exe)?\s+-enc|cmd\.exe\s*/c|/bin/(sh|bash)\s+-c|"
                             r"wget\s+https?://|curl\s+https?://|nc\s+-e|certutil\s+-decode|rundll32)")),
    ("SQL_QUERY", re.compile(r"(?i)\b(select\s+.+\s+from|insert\s+into|update\s+.+\s+set|"
                             r"delete\s+from|drop\s+table|union\s+select)\b")),
    ("FORMAT_STR", re.compile(r"%n|%s.{0,4}%s.{0,4}%s")),
    ("REGISTRY_KEY", re.compile(r"HKEY_(LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)")),
    ("GUID", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
    ("USER_AGENT", re.compile(r"Mozilla/5\.0|User-Agent:")),
    ("URL", re.compile(r"https?://[^\s'\"<>]{4,}")),
    ("EMAIL", re.compile(r"[\w.+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")),
    ("IP_PORT", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b")),
    ("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("WIN_PATH", re.compile(r"[A-Za-z]:\\[^\s\"']{2,}")),
    ("UNIX_PATH", re.compile(r"/(?:usr|etc|home|tmp|var|bin|sbin|lib|opt|root)/[^\s\"']*")),
    ("HEX_BLOB", re.compile(r"\b[0-9a-fA-F]{32,}\b")),
    ("BASE64_BLOB", re.compile(r"(?=[A-Za-z0-9+/]*[A-Za-z])(?=[A-Za-z0-9+/]*\d)[A-Za-z0-9+/]{40,}={0,2}")),
]

# CTF-style flag filename.
FLAG_FILENAME_PATTERN = re.compile(r"(?i)\bflag[\w./-]{0,20}\b")

_BLOB_MIN_ENTROPY = {"HEX_BLOB": 2.5, "BASE64_BLOB": 3.5}


def extract_strings(path, min_len=4):
    """Pure-python equivalent of `strings`: (offset, text) for printable runs.

    Runs of printable ASCII + tab, at least ``max(1, min_len)`` long. Single
    regex pass. **Reads the file; does not execute it.**
    """
    with open(path, "rb") as handle:
        data = handle.read()
    pattern = re.compile(rb"[\x20-\x7e\t]{%d,}" % max(1, min_len))
    return [(m.start(), m.group().decode("ascii", errors="ignore")) for m in pattern.finditer(data)]


def find_interesting_strings(rows):
    """Pure. (offset,text) -> [(tag, offset, text)], input order preserved."""
    from .entropy import shannon_entropy

    matches = []
    for offset, text in rows:
        for tag, pattern in INTERESTING_PATTERNS:
            m = pattern.search(text)
            if not m:
                continue
            if tag in _BLOB_MIN_ENTROPY:
                if shannon_entropy(m.group().encode()) < _BLOB_MIN_ENTROPY[tag]:
                    continue
            matches.append((tag, offset, text))
            break
    return matches


def flag_candidates(rows, min_len=3, max_len=40):
    """Pure. Sorted candidate flag-name strings (length <= max_len) matching FLAG_FILENAME_PATTERN."""
    return sorted(
        (text for _, text in rows if len(text) <= max_len and FLAG_FILENAME_PATTERN.search(text)),
        key=len,
    )
