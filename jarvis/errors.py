"""One base error type, so every failure prints what happened and how to fix it."""

from __future__ import annotations


class JarvisError(RuntimeError):
    """An expected failure with a message for the user and, when there is
    one, a concrete next step (`hint`)."""

    def __init__(self, message: str, hint: str | None = None):
        super().__init__(message)
        self.hint = hint
