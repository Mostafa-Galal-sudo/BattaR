"""M3: pure ROP-gadget byte-pattern scanner. No I/O, no execution."""

from __future__ import annotations

import re


def find_gadgets(data: bytes, base_addr: int, patterns) -> dict:
    """Search raw bytes for each (name, byte-pattern); return
    {name: [addr1, addr2, ...]} ascending. ``re.escape`` + ``re.finditer``
    (non-overlapping). Pure; no target execution."""
    found = {}
    for name, pattern in patterns:
        addrs = [base_addr + m.start() for m in re.finditer(re.escape(pattern), data)]
        if addrs:
            found[name] = addrs
    return found


def first_gadget(gadgets, name):
    """Lowest address for a gadget name, or None."""
    addrs = gadgets.get(name)
    return addrs[0] if addrs else None
