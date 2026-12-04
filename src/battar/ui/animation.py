"""M4: cosmetic UI animation. No analysis, no subprocess, no execution.

Optional animation never breaks non-interactive output.
"""

from __future__ import annotations

import sys
import threading
import time

from battar.reporting.terminal import C


def _sword_animation():
    """A quick sword-draw-and-slash animation played once before the logo
    settles. Purely cosmetic — skipped automatically on non-interactive
    output (e.g. piped to a file) since there's no point animating there."""
    if not sys.stdout.isatty():
        return

    frames = [
        r"""



                                                        ⚔""",
        r"""


                                              ⚔
                                             ╱""",
        r"""

                                    ⚔
                                   ╱
                              ────╱""",
        r"""
                          ⚔
                         ╱
                    ────╱
                   ╱
              ▄▄▄▄╱
             ▀▀▀▀""",
        r"""

   ═══════════════════════════════════════════════════►""",
        r"""

 ▓▒░═══════════════════════════════════════════════════░▒▓""",
    ]

    lines_printed = 0
    try:
        for frame in frames:
            block = f"{C.BOLD}{C.BLOOD_RED}{frame}{C.RESET}\n"
            if lines_printed:
                sys.stdout.write(f"\033[{lines_printed}A\033[J")
            sys.stdout.write(block)
            sys.stdout.flush()
            lines_printed = block.count("\n")
            time.sleep(0.09)
        if lines_printed:
            sys.stdout.write(f"\033[{lines_printed}A\033[J")
            sys.stdout.flush()
    except Exception:
        # never let a cosmetic animation crash the actual tool
        pass


class _CuttingAnimation:
    """A small in-place looping sword animation that plays on the REAL
    terminal (bypassing any stdout redirect) for as long as recon is
    actually running, then stops cleanly once the work is done."""

    FRAMES = [
        r"""  ⚔╲
   ╲
    ╲""",
        r"""   ⚔
  ╱ ╲""",
        r"""  ╱⚔
 ╱""",
        r"""  ✦⚡✦""",
    ]

    def __init__(self, label, real_stream=None):
        self.label = label
        self.stream = real_stream or sys.stdout
        self._stop = threading.Event()
        self._thread = None
        self._lines_printed = 0

    def _write(self, text):
        try:
            self.stream.write(text)
            self.stream.flush()
        except Exception:
            pass

    def _render(self, frame):
        block = f"{C.BOLD}{C.BLOOD_RED}{frame}{C.RESET}\n{C.GRAY}⚔ cutting through {self.label}...{C.RESET}\n"
        if self._lines_printed:
            self._write(f"\033[{self._lines_printed}A\033[J")
        self._write(block)
        self._lines_printed = block.count("\n")

    def _run(self):
        if not self.stream.isatty():
            return
        i = 0
        try:
            while not self._stop.is_set():
                self._render(self.FRAMES[i % len(self.FRAMES)])
                i += 1
                self._stop.wait(0.12)
        except Exception:
            pass

    def start(self):
        if not self.stream.isatty():
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1)
        if self._lines_printed:
            self._write(f"\033[{self._lines_printed}A\033[J")


def intro_banner():
    _sword_animation()

    art = r"""
██████╗  █████╗ ████████╗████████╗ █████╗ ██████╗
██╔══██╗██╔══██╗╚══██╔══╝╚══██╔══╝██╔══██╗██╔══██╗
██████╔╝███████║   ██║      ██║   ███████║██████╔╝
██╔══██╗██╔══██║   ██║      ██║   ██╔══██║██╔══██╗
██████╔╝██║  ██║   ██║      ██║   ██║  ██║██║  ██║
╚═════╝ ╚═╝  ╚═╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝
""".rstrip("\n")

    print(f"{C.BOLD}{C.BLOOD_RED}{art}{C.RESET}")
    subtitle = "Battar — بتّار — red-core toolkit"
    width = max(len(l) for l in art.split("\n"))
    pad = max(0, (width - len(subtitle)) // 2)
    print(f"{' ' * pad}{C.BOLD}{C.GRAY}{subtitle}{C.RESET}\n")















