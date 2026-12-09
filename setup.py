"""Setuptools hooks; project metadata lives in ``pyproject.toml``."""

from __future__ import annotations

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


class BuildPy(build_py):
    """Package the compatibility CLI implementation in built distributions."""

    def run(self) -> None:
        super().run()
        source = Path(__file__).resolve().parent / "battar.py"
        target = Path(self.build_lib) / "battar_root.py"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


setup(cmdclass={"build_py": BuildPy})
