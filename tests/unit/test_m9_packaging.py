"""M9 packaging contracts; clean-wheel verification is performed separately."""

from __future__ import annotations

import sys
try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]


def test_pyproject_packaging_paths_and_console_script():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]

    readme = project["readme"]
    assert (ROOT / readme).is_file()
    assert project["scripts"]["battar"] == "battar.cli:main"
    assert data["tool"]["setuptools"]["package-dir"] == {"": "src"}
    assert data["tool"]["setuptools"]["packages"]["find"]["where"] == ["src"]
    assert (ROOT / "src" / "battar" / "cli.py").is_file()


def test_parse_args_accepts_explicit_argv(battar):
    args = battar.parse_args(["sample.elf", "--json", "--section", "entropy", "--limit", "3"])
    assert args.binary == "sample.elf"
    assert args.json is True
    assert args.section == ["entropy"]
    assert args.limit == 3


def test_console_main_forwards_explicit_argv_and_return(monkeypatch):
    import battar.cli as cli

    called = {}

    def fake_main(argv=None):
        called["argv"] = argv
        return 17

    monkeypatch.setitem(sys.modules, "battar_root", SimpleNamespace(main=fake_main))
    result = cli.main(["sample.elf", "--json"])
    assert result == 17
    assert called["argv"] == ["sample.elf", "--json"]
