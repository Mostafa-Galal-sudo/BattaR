"""Optional read-only external integrations.

External analyzer programs inspect target bytes; they are not target execution.
No integration in this module requires an optional tool, runs a shell, or changes
analysis output when a tool is absent. Failure at an individual integration is
reported to its caller and must not make unrelated analysis fail.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from typing import Optional

from battar.core import ToolIntegrationResult


# Tool name, accepted executable names, capabilities. Versions are intentionally
# not probed: availability discovery must not invoke arbitrary installed tools.
OPTIONAL_TOOLS: tuple[tuple[str, tuple[str, ...], list[str]], ...] = (
    ("diec", ("diec", "die"), ["format", "linker", "compiler", "libraries", "protector", "packer"]),
    ("capa", ("capa",), ["capability matching", "ATT&CK mappings", "namespaces"]),
    ("ROPgadget", ("ROPgadget",), ["ROP/JOP gadget discovery"]),
    ("ropper", ("ropper",), ["ROP gadget discovery"]),
    ("file", ("file",), ["file-type identification"]),
)


def probe_optional_tools(
    which: Optional[Callable[[str], Optional[str]]] = None,
) -> list[ToolIntegrationResult]:
    """Return availability for optional read-only tools without invoking them.

    ``which`` is injectable for tests. No version command, target analysis, or
    shell invocation is performed. A discovered executable is not proof that a
    later read-only invocation will succeed; callers still handle runtime
    timeout/error/output failures.
    """
    find_executable = shutil.which if which is None else which
    results: list[ToolIntegrationResult] = []

    for tool, executables, capabilities in OPTIONAL_TOOLS:
        executable = next((found for name in executables if (found := find_executable(name))), None)
        results.append(ToolIntegrationResult(
            tool=tool,
            available=executable is not None,
            success=executable is not None,
            version=None,
            capabilities=list(capabilities),
            limitations=(
                [] if executable is not None
                else ["Optional tool not found; built-in analysis/fallback remains available."]
            ),
            metadata={
                "executable": executable,
                "executable_names": list(executables),
                "version_checked": False,
            },
        ))

    return results
