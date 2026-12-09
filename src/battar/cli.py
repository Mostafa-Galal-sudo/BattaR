"""Installed console entry point; the repository-root ``battar.py`` stays compatible."""

from __future__ import annotations

import sys


def main(argv=None):
    """Run BattaR, optionally receiving an explicit argument vector."""
    import battar_root

    # Format analyzers and rendering helpers resolve the compatibility module
    # under this name first; console scripts are not run as ``__main__.py`` in
    # the source checkout. Do not displace an existing test/embedding module.
    sys.modules.setdefault("battar_under_test", battar_root)
    return battar_root.main(argv)
