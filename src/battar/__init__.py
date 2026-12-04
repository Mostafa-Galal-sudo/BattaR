"""BattaR — quick static recon for ELF & PE binaries.

M1 introduces the typed analysis report model (``battar.core``) and a
backward-compatible legacy JSON adapter (``battar.reporting.legacy``).

The original single-file implementation is still exposed unchanged at the
repository root as ``battar.py``; it remains the compatibility entry point
and is *not* modified in this milestone.
"""

from __future__ import annotations

__version__ = "0.1.0"
SCHEMA_VERSION = "2.0.0"

__all__ = ["__version__", "SCHEMA_VERSION"]
