"""Argument parsing construction for BattaR's compatibility CLI.

The repository-root ``battar.py`` injects its stable constants (section list,
defaults, version, dynamic-execution flag); output and ordering are unchanged.
"""

from __future__ import annotations

import argparse


def _positive_int(min_value=0):
    def validator(value):
        try:
            ivalue = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{value!r} is not an integer")
        if ivalue < min_value:
            raise argparse.ArgumentTypeError(f"must be >= {min_value}, got {ivalue}")
        return ivalue
    return validator


def parse_args(
    argv=None,
    *,
    all_sections,
    default_limit,
    version,
    dynamic_execution_flag,
):
    parser = argparse.ArgumentParser(
        prog="battar",
        description="Quick static recon for ELF & PE (exe) binaries",
        # Keep existing invocation/error wrapping stable; new options appear in
        # the options list but aren't silently folded into every legacy usage.
        usage=(
            "battar [-h] [--version] [--section NAME [NAME ...]] [--all] [--limit N]\n"
            "              [--min-len N] [--auto-offset] [--auto-offset-timeout SECONDS]\n"
            "              [--allow-target-execution] [--json]\n"
            "              binary"
        ),
    )
    parser.add_argument(
        "--version", action="version", version=version,
        help="Print the package version and exit",
    )
    parser.add_argument("binary", nargs="?", help="Path to the binary to analyze")
    parser.add_argument(
        "--section", "--sections", dest="section", nargs="+", metavar="NAME",
        choices=all_sections,
        help=f"Only show these listing sections. Choices: {', '.join(all_sections)}. "
             f"(file info & protections always print)"
    )
    parser.add_argument(
        "--all", action="store_true",
        help="Show every entry in listing sections (no truncation)"
    )
    parser.add_argument(
        "--limit", type=_positive_int(0), default=default_limit, metavar="N",
        help=f"Max rows to show per listing section before truncating (default: {default_limit})"
    )
    parser.add_argument(
        "--min-len", type=_positive_int(1), default=4, metavar="N",
        help="Minimum length for the strings section (default: 4)"
    )
    parser.add_argument(
        "--auto-offset", action="store_true",
        help="DYNAMIC: actually run the target locally with a cyclic pattern to auto-detect the "
             "overflow OFFSET for --section exploit. Off by default. NOT sufficient on its own: "
             "requires explicit authorization via " + dynamic_execution_flag + ", TTY confirmation, "
             "and a verified safe environment, else refused."
    )
    parser.add_argument(
        "--auto-offset-timeout", type=_positive_int(1), default=5, metavar="SECONDS",
        help="How long to wait for the target to crash during --auto-offset (default: 5)"
    )
    parser.add_argument(
        dynamic_execution_flag, dest="allow_target_execution", action="store_true",
        help="DYNAMIC SAFETY: explicitly authorize BattaR to execute the analyzed target "
             "locally for authorized dynamic analysis (e.g. --auto-offset). Requires a TTY "
             "confirmation interactively, a verified safe environment, and is REFUSED if those "
             "cannot be established. Without this flag, static analysis never executes the target."
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Print the risk summary as a single JSON object instead of colored terminal "
             "output — for piping into a report generator or another tool"
    )
    parser.add_argument(
        "--yara-rules", metavar="PATH",
        help="Optional local YARA rules directory/file; run `yara` matching when `yara` is installed"
    )
    parser.add_argument(
        "--extract-embedded", metavar="DIR",
        help="Explicitly extract embedded data with `binwalk` into DIR when `binwalk` is installed"
    )
    parser.add_argument(
        "--rop-goal", metavar="GOAL", default="system",
        help="Goal for --section rop-chain: system | execve | orw | system(\"/bin/sh\") (no execution)"
    )
    parser.add_argument(
        "--libc-db", metavar="PATH",
        help="Opt-in local libc database (JSON/JSONL/dir); match leaked addresses; no network; no execution"
    )
    parser.add_argument(
        "--libc-leak", action="append", default=[], metavar="symbol=address",
        help="Repeatable leaked symbol address (e.g. --libc-leak puts=0x7f...); symbol + address pairs only"
    )
    parser.add_argument(
        "--report", nargs=2, metavar=("html", "OUT.html"),
        help="Write a self-contained HTML report rendering the same findings + summary; no external assets"
    )
    parser.add_argument(
        "--batch", metavar="GLOB",
        help="Analyze every file matching a directory/glob; with --json emit one JSON document per file"
    )
    args = parser.parse_args(argv)

    if not args.binary and not args.batch:
        parser.error("the following arguments are required: binary")

    if args.report:
        if str(args.report[0]).lower() != "html":
            parser.error("--report currently supports only 'html'; usage: --report html OUT.html")
        if args.batch:
            parser.error("--report cannot be combined with --batch; render per-file or aggregate separately")
        if not args.report[1]:
            parser.error("--report html requires OUT.html")

    # Fail fast: --auto-offset only applies to `--section exploit`; an invalid
    # combination is an argument error (exit 2), checked before any analysis,
    # target inspection, or dynamic-safety prompting happens.
    if args.auto_offset and (not args.section or "exploit" not in args.section):
        parser.error("--auto-offset requires --section exploit (nothing else can apply it)")

    return args
