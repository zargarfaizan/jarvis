"""Mask secrets before text leaves Jarvis: reports, logs and AI requests.

Two kinds of rule:
- provider formats with a distinctive prefix (AWS, GitHub, Slack, Google,
  Stripe, private keys, JWTs), masked wherever they appear;
- a quoted value assigned to a secret-sounding name (password, token,
  api_key, ...), masked only in that assignment context, so ordinary
  strings, hashes and ids are left alone.

Masks keep the first 4 characters and the length, which is enough to tell
two secrets apart in a report without revealing either.
"""

from __future__ import annotations

import re

_PREFIXED = [
    ("private-key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
]

_NAMES = (r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
          r"private[_-]?key|client[_-]?secret|auth|credential|signing[_-]?key)")

# NAME = "value"  /  NAME: 'value'  /  "NAME": "value"  /  NAME="value"
_ASSIGNED = re.compile(
    r"""(?ix)
    (?P<name>[\w.-]*""" + _NAMES + r"""[\w.-]*)
    (?P<sep>["']?\s*[:=]\s*)
    (?P<q>["'`])(?P<value>[^"'`\s]{6,})(?P=q)
    """)

# Values that are placeholders, not secrets.
_PLACEHOLDER = re.compile(r"^(?:\$\{?[\w.]+\}?|<[^>]+>|x{4,}|\*{4,}|changeme|"
                          r"example|your[_-].*|redacted.*|process\.env.*)$", re.I)


def mask(value: str) -> str:
    return f"{value[:4]}…[redacted {len(value)} chars]"


def redact(text: str | None) -> str:
    """Return `text` with secrets masked. Safe to call on anything."""
    if not text:
        return text or ""
    for _, rx in _PREFIXED:
        text = rx.sub(lambda m: mask(m.group(0)), text)

    def assigned(m: re.Match) -> str:
        value = m.group("value")
        if _PLACEHOLDER.match(value) or "…[redacted" in value:
            return m.group(0)
        return f"{m.group('name')}{m.group('sep')}{m.group('q')}{mask(value)}{m.group('q')}"

    return _ASSIGNED.sub(assigned, text)


def contains_secret(text: str | None) -> bool:
    return bool(text) and redact(text) != text
