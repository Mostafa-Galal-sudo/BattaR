"""Streaming, lifecycle-safe stdout capture used by the CLI."""

from __future__ import annotations


class _TeeStream:
    """A `sys.stdout` replacement that spools output to a real-fileno tempfile
    and, when ``live`` is set, forwards every write immediately.

    Successful output ordering and content are unchanged; what changes is *when*
    output reaches the real terminal, and that nothing captured is lost on
    teardown. `fileno()` returns the spool's file descriptor, which pwntools
    needs; output another process writes straight to that descriptor would only
    reach the spool, as before. All setup/teardown is owned by `main()`.
    """

    def __init__(self, spool, live=None):
        self.spool = spool
        self.live = live

    # io.TextIOBase-style surface the prints and libraries inside analysis use.
    @property
    def encoding(self):
        return getattr(self.spool, "encoding", "utf-8")

    @property
    def closed(self):
        return self.spool.closed

    def write(self, text):
        if not isinstance(text, str):  # print() always sends str; be forgiving
            text = str(text)
        self.spool.write(text)
        self.spool.flush()
        if self.live is not None:
            self.live.write(text)
            self.live.flush()
        return len(text)

    def writelines(self, lines):
        for line in lines:
            self.write(line)

    def flush(self):
        try:
            self.spool.flush()
        except Exception:
            pass
        if self.live is not None:
            try:
                self.live.flush()
            except Exception:
                pass

    def isatty(self):
        return self.spool.isatty()

    def fileno(self):
        return self.spool.fileno()
