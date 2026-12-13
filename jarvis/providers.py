"""AI providers for the review step. All optional; Jarvis works without any.

| Provider | Cost | Where code goes | Enabled by |
|:--|:--|:--|:--|
| `none` (default) | none | nowhere | default |
| `manual` | none | your own interactive Claude Code session | `--provider manual` |
| `claude_code` | your own Claude subscription | Anthropic, under your plan | `--provider claude_code` |
| `local` | none | a model on your machine (OpenAI-compatible, e.g. Ollama) | `--provider local` |
| `anthropic_api` | **paid per call** | Anthropic API | `--provider anthropic_api` **and** `allow_paid_api = true` |

Every provider gets a system prompt and a text prompt and returns text.
Parsing and validation happen in jarvis.review, the same for all.

The `claude_code` provider follows D4 and D5 in DEVELOPMENT_PLAN.md:
- runs the user's own, unmodified `claude` binary, signed in by the user;
  Jarvis never reads, stores or passes credentials;
- from an empty temporary folder, so no project's `.claude/` settings,
  hooks or `.mcp.json` load; with every tool removed and no MCP servers;
- with billing variables removed from the environment, after
  `claude auth status` confirms a subscription login, and stops the run if
  the session still reports an API key source;
- a usage-limit response raises UsageLimit, which pauses the assessment.
  Jarvis never falls back to a paid provider.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from jarvis.doctor import BILLING_VARS, SUBSCRIPTION_METHODS
from jarvis.errors import JarvisError

PROVIDERS = ("none", "manual", "claude_code", "local", "anthropic_api")


class ProviderUnavailable(JarvisError):
    """Not installed, not signed in, or not allowed: review is skipped and
    everything else still works."""


class AuthRefused(ProviderUnavailable):
    """Signed in with something other than a subscription (would bill)."""


class UsageLimit(JarvisError):
    """The subscription's usage limit was reached: pause, resume later."""

    def __init__(self, message: str, resets_at: str | None = None):
        super().__init__(message, "run `jarvis resume <assessment>` after the "
                                  "limit resets" + (f" ({resets_at})" if resets_at else ""))
        self.resets_at = resets_at


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0
    cost_usd: float | None = None      # only for the paid API path

    def add(self, other: dict) -> None:
        self.calls += 1
        self.input_tokens += int(other.get("input_tokens") or 0)
        self.output_tokens += int(other.get("output_tokens") or 0)
        self.seconds += float(other.get("seconds") or 0)
        if other.get("cost_usd") is not None:
            self.cost_usd = (self.cost_usd or 0) + float(other["cost_usd"])


@dataclass
class Provider:
    name: str = "none"
    model: str | None = None
    usage: Usage = field(default_factory=Usage)

    def check(self) -> None:
        raise ProviderUnavailable("AI review is off (provider: none)",
                                  "pass --review --provider claude_code to use your "
                                  "Claude subscription")

    def complete(self, system: str, prompt: str) -> str:
        raise ProviderUnavailable("AI review is off")


# --- Claude Code, with the user's own subscription ------------------------

REQUIRED_FLAGS = ("--print", "--output-format", "--verbose", "--tools",
                  "--disallowedTools", "--strict-mcp-config", "--setting-sources",
                  "--no-session-persistence", "--system-prompt")
LIMIT_TEXT = re.compile(r"usage limit|rate limit|limit reached|too many requests|"
                        r"overloaded|quota", re.I)


def scrubbed_env() -> dict:
    return {k: v for k, v in os.environ.items() if k not in BILLING_VARS}


@dataclass
class ClaudeCode(Provider):
    name: str = "claude_code"
    timeout_seconds: int = 300
    _checked: bool = False

    def _run(self, args: list[str], cwd: str, **kw):
        return subprocess.run(["claude", *args], capture_output=True, text=True,
                              env=scrubbed_env(), cwd=cwd, **kw)

    def check(self) -> None:
        if self._checked:
            return
        if not shutil.which("claude"):
            raise ProviderUnavailable("Claude Code is not installed",
                                      "install Claude Code and run `claude auth login`")
        with tempfile.TemporaryDirectory(prefix="jarvis-claude-") as empty:
            help_text = self._run(["--help"], empty, timeout=30).stdout
            missing = [f for f in REQUIRED_FLAGS if f not in help_text]
            if missing:
                raise ProviderUnavailable(
                    f"this Claude Code version lacks {', '.join(missing)}",
                    "update Claude Code (`claude update`)")
            st = self._run(["auth", "status"], empty, timeout=30)
        try:
            method = json.loads(st.stdout or "{}").get("authMethod")
        except json.JSONDecodeError:
            method = None
        if method in (None, "none") or st.returncode != 0:
            raise ProviderUnavailable("Claude Code is not signed in",
                                      "run `claude auth login` with your own account")
        if method not in SUBSCRIPTION_METHODS:
            raise AuthRefused(
                f"Claude Code is signed in with {method}, which bills an API or cloud "
                "account; Jarvis only uses a Claude subscription",
                "run `claude auth login` and choose your Claude account; remove "
                "apiKeyHelper or API keys from your Claude settings")
        self._checked = True

    def command(self, system: str) -> list[str]:
        cmd = ["claude", "--print", "--output-format", "stream-json", "--verbose",
               "--tools", "", "--disallowedTools", "*", "--strict-mcp-config",
               "--setting-sources", "user", "--no-session-persistence",
               "--system-prompt", system]
        if self.model:
            cmd += ["--model", self.model]
        return cmd

    def complete(self, system: str, prompt: str) -> str:
        self.check()
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="jarvis-claude-") as empty:
            proc = subprocess.Popen(self.command(system), stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, env=scrubbed_env(), cwd=empty)
            # The read loop below blocks, so a timer enforces the timeout.
            watchdog = threading.Timer(self.timeout_seconds, proc.kill)
            watchdog.start()
            try:
                proc.stdin.write(prompt)
                proc.stdin.close()
                result, text_parts = None, []
                for line in proc.stdout:
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if event.get("type") == "system" and event.get("subtype") == "init":
                        src = event.get("apiKeySource", "none")
                        if src not in (None, "none"):
                            proc.kill()
                            raise AuthRefused(
                                f"the Claude session reported API key source {src!r}; "
                                "stopped before any review was sent",
                                "remove apiKeyHelper / API keys from your Claude settings")
                    if event.get("type") == "system" and event.get("subtype") == "api_retry" \
                            and event.get("error") == "rate_limit" \
                            and event.get("attempt", 0) >= 2:
                        proc.kill()
                        raise UsageLimit("Claude usage or rate limit reached")
                    if event.get("type") == "assistant":
                        for block in (event.get("message") or {}).get("content", []):
                            if block.get("type") == "text":
                                text_parts.append(block.get("text", ""))
                    if event.get("type") == "result":
                        result = event
                proc.wait(timeout=self.timeout_seconds)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise JarvisError("Claude Code did not answer in time") from None
            finally:
                watchdog.cancel()
                if proc.poll() is None:
                    proc.kill()
        if result is None:
            raise JarvisError("Claude Code ended without a result: "
                              + (proc.stderr.read()[-300:] if proc.stderr else ""))
        text = result.get("result") or "".join(text_parts)
        if result.get("is_error") or result.get("subtype", "success") != "success":
            if LIMIT_TEXT.search(text or ""):
                m = re.search(r"resets?\s+(?:at\s+)?([^.\n]+)", text or "", re.I)
                raise UsageLimit(f"Claude usage limit reached: {text[:200]}",
                                 m.group(1).strip() if m else None)
            raise JarvisError(f"Claude Code returned an error: {(text or '')[:300]}")
        u = result.get("usage") or {}
        self.usage.add({"input_tokens": u.get("input_tokens"),
                        "output_tokens": u.get("output_tokens"),
                        "seconds": time.monotonic() - started})
        return text


# --- local OpenAI-compatible model (Ollama, LM Studio) ---------------------

@dataclass
class Local(Provider):
    name: str = "local"
    base_url: str = "http://localhost:11434/v1"
    model: str | None = "qwen2.5-coder:14b"
    timeout_seconds: int = 600

    def check(self) -> None:
        host = urllib.request.urlparse(self.base_url).hostname
        if host not in ("localhost", "127.0.0.1", "::1"):
            raise ProviderUnavailable(f"the local provider only talks to this machine, "
                                      f"not {host}", "set base_url to localhost")

    def complete(self, system: str, prompt: str) -> str:
        self.check()
        started = time.monotonic()
        body = json.dumps({"model": self.model, "temperature": 0,
                           "messages": [{"role": "system", "content": system},
                                        {"role": "user", "content": prompt}]}).encode()
        req = urllib.request.Request(self.base_url.rstrip("/") + "/chat/completions",
                                     data=body, headers={"content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as r:
                data = json.loads(r.read())
        except (urllib.error.URLError, TimeoutError) as e:
            raise ProviderUnavailable(f"no local model server at {self.base_url}: {e}",
                                      "start Ollama (or LM Studio) and pull the model")
        u = data.get("usage") or {}
        self.usage.add({"input_tokens": u.get("prompt_tokens"),
                        "output_tokens": u.get("completion_tokens"),
                        "seconds": time.monotonic() - started})
        return data["choices"][0]["message"]["content"]


# --- paid API, off unless explicitly allowed ------------------------------

@dataclass
class AnthropicAPI(Provider):
    name: str = "anthropic_api"
    model: str | None = "claude-sonnet-5-5"
    api_url: str = "https://api.anthropic.com/v1/messages"
    allow_paid: bool = False
    timeout_seconds: int = 120

    def check(self) -> None:
        if not self.allow_paid:
            raise ProviderUnavailable(
                "the paid API provider is disabled",
                "it bills per call; set allow_paid_api = true under [review] in "
                "jarvis.toml if you really want it")
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise ProviderUnavailable("ANTHROPIC_API_KEY is not set")

    def complete(self, system: str, prompt: str) -> str:
        self.check()
        started = time.monotonic()
        body = json.dumps({"model": self.model, "max_tokens": 4000, "system": system,
                           "messages": [{"role": "user", "content": prompt}]}).encode()
        req = urllib.request.Request(self.api_url, data=body, method="POST", headers={
            "x-api-key": os.environ["ANTHROPIC_API_KEY"],
            "anthropic-version": "2023-06-01", "content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as r:
                data = json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise UsageLimit("API rate limit reached") from None
            raise JarvisError(f"API returned {e.code}") from None
        u = data.get("usage") or {}
        self.usage.add({"input_tokens": u.get("input_tokens"),
                        "output_tokens": u.get("output_tokens"),
                        "seconds": time.monotonic() - started})
        return "".join(b.get("text", "") for b in data.get("content", [])
                       if b.get("type") == "text")


@dataclass
class Manual(Provider):
    """Calls no model: pending findings are written as review packs for the
    person's own interactive session (see jarvis.review.write_pack)."""
    name: str = "manual"

    def check(self) -> None:
        return None

    def complete(self, system: str, prompt: str) -> str:
        raise ProviderUnavailable("the manual provider calls no model")


@dataclass
class Scripted(Provider):
    """For tests and the benchmark's recorded reviews: replies from a function."""
    name: str = "scripted"
    reply: object = None

    def check(self) -> None:
        return None

    def complete(self, system: str, prompt: str) -> str:
        self.usage.add({})
        return self.reply(system, prompt)


def make(name: str, settings) -> Provider:
    r = settings.review
    if name == "none":
        return Provider()
    if name == "claude_code":
        return ClaudeCode(model=r.model or None, timeout_seconds=r.timeout_seconds)
    if name == "local":
        return Local(base_url=r.local_base_url, model=r.local_model)
    if name == "anthropic_api":
        return AnthropicAPI(model=r.api_model, allow_paid=r.allow_paid_api)
    if name == "manual":
        return Manual()
    raise JarvisError(f"unknown provider {name!r}", "use one of: " + ", ".join(PROVIDERS))
