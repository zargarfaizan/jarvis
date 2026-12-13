"""Live progress for long steps.

In a terminal, a single line updates every second with the step, elapsed
time and findings so far. Anywhere else (CI logs, pipes) it prints one
plain line when a step starts and one when it ends, so logs stay readable.
"""

from __future__ import annotations

import sys
import threading
import time
from contextlib import contextmanager


class Progress:
    def __init__(self, stream=None, interactive: bool | None = None, log=print):
        self.stream = stream or sys.stderr
        self.interactive = self.stream.isatty() if interactive is None else interactive
        self.log = log
        self.found = 0

    @contextmanager
    def step(self, label: str):
        start = time.monotonic()
        stop = threading.Event()
        state = {"suffix": ""}

        def tick():
            while not stop.wait(1.0):
                elapsed = int(time.monotonic() - start)
                self.stream.write(f"\r      {label} … {elapsed}s"
                                  f"{state['suffix']}\033[K")
                self.stream.flush()

        if self.interactive:
            thread = threading.Thread(target=tick, daemon=True)
            thread.start()
        else:
            self.log(f"      {label} …")
        try:
            yield state
        finally:
            stop.set()
            elapsed = round(time.monotonic() - start, 1)
            if self.interactive:
                self.stream.write("\r\033[K")
                self.stream.flush()
            self.log(f"      {label}: done in {elapsed}s{state['suffix']}")
