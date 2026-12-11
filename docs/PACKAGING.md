# Packaging

## Licence

MIT. Root `LICENSE` contains the verbatim MIT license; `pyproject.toml`
declares `license = "MIT"` and `license-files = ["LICENSE"]`, and
`Readme.md` links the same licence. Metadata, file, and readme agree.
`docs/LEGACY_README.md` is preserved verbatim and doesn't control current
licence metadata.

## Source layout

Source checkout:

```text
battar.py                     repository-root compatibility CLI
src/battar/                   installed `battar` package
src/battar/cli.py             `battar = battar.cli:main`
```

Wheel layout:

```text
battar/                       installed package
battar/cli.py                 console entry point
battar_root.py                packaged implementation copy
```

The actual packaged copy generated in build output is top-level `battar_root.py`
inside the wheel, not `src/battar_root.py`. Source checkouts keep original
`battar.py`. Package-dir maps source root `""` to `src`. Custom `setup.py`
`BuildPy` copies repository-root `battar.py` into `build_lib/battar_root.py`.

## Build

```bash
python -m pip install .
python -m pip install '.[elf,pe,dev]'
python -m pip wheel . --no-build-isolation --no-deps -w dist
```

Build backend `setuptools.build_meta`. Requires `setuptools>=68`. Python
`>=3.10`. Project version `0.1.0`, read dynamically from the single source
`battar.__version__`; `battar --version` prints it. Package discovery
finds `battar`, `battar.formats`, `battar.formats.elf`, `battar.formats.pe`,
`battar.analysis`, `battar.reporting`, `battar.core`, `battar.ui`, and all
other `src` packages. Package data/readme are included by setuptools readme
handling; `Readme.md` `docs` `tests` `scripts` need not ship.
`pyproject.readme` points to `Readme.md`. No CLI output change.

Project script:

```toml
[project.scripts]
battar = "battar.cli:main"
```

Console `main(argv=None)`. Calls `battar_root.main(argv)`. Root
`main(argv=None)`. `parse_args(argv=None)`. Root `main` + `parse_args`
are extended only to accept explicit `argv`; no new CLI flags. Existing
`python battar.py`. Console `battar`. Generated exploit output remains generated
text, not packaging output.

When console runs:
`sys.modules.setdefault("battar_under_test", battar_root)`. `_render`,
`_forward`, `_exc`, rendering helpers + error classes resolve compatibility
module. An existing embedded module registered under `battar_under_test` is not
displaced. No repository-root scan is required for installed wheels.

`_SRC` source checkout inserts repository `src` `sys.path`. In an
installed wheel, `_SRC` checkout paths are absent and are not inserted;
site-packages already contains `battar` + `battar_root`. No rebuilding of
`battar` from source at runtime.

## Optional dependencies

```toml
[project.optional-dependencies]
elf = ["pwntools>=4.11"]
pe = ["pefile>=2023.2.7"]
dev = ["pytest>=8.0", "pytest-cov>=5.0", "pytest-timeout>=2.0", "jsonschema>=4.0"]
```

Core `dependencies` remains empty. Missing `pwntools` `pefile` do not
prevent `pip install .`. Requested ELF/PE analysis reports `MissingDependencyError`
when required parser isn't installed. Best-effort `file`, `diec`, `die`, `capa`, `ROPgadget`, `ropper`, `upx`,
`yara`, `binwalk` are `shutil.which` optional; `capstone` is a separate
optional Python extra (`capstone`). No third-party binary/package is bundled;
nothing is installed by this feature. `upx` runs only with explicit `unpack`
on a copy. No target tools are
needed for `battar --help`. No shell packaging commands are run by BattaR
analysis.

## Clean verification

```bash
python -m pytest -q -p no:cacheprovider
python -m pytest -q -p no:cacheprovider tests/security
python scripts/capture_baseline.py --check
python -m ruff check src/battar/cli.py setup.py tests/unit/test_m9_packaging.py
```

Clean-wheel verification (already performed for M9):

```bash
python -m pip wheel . --no-build-isolation --no-deps -w /tmp/battar-wheel
python -m venv /tmp/battar-packaging-venv
/tmp/battar-packaging-venv/bin/python -m pip install --no-deps /tmp/battar-wheel/battar-0.1.0-py3-none-any.whl
/tmp/battar-packaging-venv/bin/battar --help
```

Windows uses `Scripts\battar.exe` and a temporary directory instead of `/tmp`.
Run installation + `battar` outside repository root to avoid shadowing
`src/battar` + `battar.py`. `pip install --no-deps` + imports.
Clean venv test used `battar --help`, `battar_root`, `battar.integrations`,
`battar.risk_v2`, `battar.__version__`. Clean wheel output was verified.
No `build`, `dist`, `*.egg-info` generated artifacts should remain in git.
Built artifacts are generated, not source.
