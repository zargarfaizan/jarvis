"""`jarvis doctor`: check everything Jarvis needs, and say how to fix it.

Required checks decide the exit code. Optional ones (GitHub token, Claude
Code) only warn: Jarvis works without them, with fewer features.

The Claude Code check is read-only. It runs `claude --version` and
`claude auth status` from an empty temporary folder (so no project's
`.claude/` settings or hooks load), with API-key and cloud-provider
variables removed, which is how Jarvis will call Claude for AI review. It
reports only the login method, never an account name, email or token.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass

from jarvis import sandbox
from jarvis.config import Settings
from jarvis.github import find_token

# Variables that would make Claude Code bill an API account or a cloud
# provider instead of the user's subscription. Jarvis strips them from its
# own Claude calls (milestone M4); doctor warns if they're set.
BILLING_VARS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
                "ANTHROPIC_PROFILE", "CLAUDE_CODE_USE_BEDROCK",
                "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY")

SUBSCRIPTION_METHODS = {"claude.ai", "oauth_token"}


@dataclass
class Check:
    name: str
    status: str            # ok | warn | fail
    detail: str
    fix: str = ""
    required: bool = True


def scrubbed_env() -> dict:
    return {k: v for k, v in os.environ.items() if k not in BILLING_VARS}


def _run(cmd: list[str], timeout: int = 20, env=None, cwd=None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, env=env, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return None


def check_python() -> Check:
    v = sys.version_info
    ok = v >= (3, 11)
    return Check("Python", "ok" if ok else "fail", f"{v.major}.{v.minor}.{v.micro}",
                 "" if ok else "install Python 3.11 or newer")


def check_git() -> Check:
    if not shutil.which("git"):
        return Check("Git", "fail", "not found", "install Git")
    p = _run(["git", "--version"])
    return Check("Git", "ok", p.stdout.strip() if p and p.stdout else "found")


def check_runtime(settings: Settings) -> tuple[Check, str | None]:
    try:
        runtime = sandbox.detect_runtime(settings.sandbox.runtime)
    except sandbox.SandboxError:
        installed = [n for n in ("docker", "podman") if shutil.which(n)]
        if installed:
            return Check("Container runtime", "fail",
                         f"{installed[0]} is installed but not running",
                         f"start {installed[0]} (for Docker Desktop, open the app)"), None
        return Check("Container runtime", "fail", "no Docker or Podman found",
                     "install Docker Desktop or Podman; scanners only run in a "
                     "container"), None
    return Check("Container runtime", "ok", runtime), runtime


def check_image(settings: Settings, runtime: str | None) -> Check:
    if runtime is None:
        return Check("Scanner image", "fail", "skipped: no container runtime",
                     "fix the container runtime first")
    if not sandbox.image_exists(runtime, settings.sandbox.image):
        return Check("Scanner image", "fail", f"{settings.sandbox.image} not built",
                     "run `jarvis setup` (takes a few minutes, once)")
    try:
        info = sandbox.image_info(runtime, settings.sandbox)
    except (OSError, subprocess.SubprocessError):
        info = sandbox.ImageInfo(notes=["could not read image details"])
    if not info.versions:
        return Check("Scanner image", "warn",
                     f"{settings.sandbox.image} predates version and resource tracking",
                     "run `jarvis setup` to rebuild it", required=False)
    v = info.versions
    return Check("Scanner image", "ok",
                 f"semgrep {v.get('semgrep')}, bandit {v.get('bandit')}, "
                 f"osv-scanner {v.get('osv-scanner')}, rules "
                 f"{str(v.get('semgrep-rules', ''))[:12]}")


def check_workdir(settings: Settings) -> Check:
    target = settings.workdir
    probe_dir = target if target.exists() else target.parent
    try:
        probe_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=probe_dir):
            pass
    except OSError as e:
        return Check("Work folder", "fail", f"{target}: not writable ({e.strerror})",
                     "set `workdir` in jarvis.toml to a folder you can write to")
    return Check("Work folder", "ok", str(target))


def check_github() -> Check:
    if find_token():
        return Check("GitHub token", "ok", "found (5,000 API requests/hour)",
                     required=False)
    return Check("GitHub token", "warn", "none (60 API requests/hour)",
                 "set GITHUB_TOKEN, or run `gh auth login`; no extra "
                 "permissions are needed", required=False)


def check_claude() -> list[Check]:
    """Optional AI review. Never reads credential files; never prints
    anything from `auth status` except the method."""
    checks = []
    exe = shutil.which("claude")
    if not exe:
        return [Check("Claude Code", "warn",
                      "not installed: AI review will be skipped, everything "
                      "else works", "optional: install Claude Code and run "
                      "`claude auth login` with your own account", required=False)]
    with tempfile.TemporaryDirectory(prefix="jarvis-doctor-") as empty:
        env = scrubbed_env()
        ver = _run(["claude", "--version"], env=env, cwd=empty)
        status = _run(["claude", "auth", "status"], env=env, cwd=empty)
    version = (ver.stdout.strip().splitlines() or ["unknown"])[0] if ver and ver.stdout \
        else "unknown"
    method = None
    if status and status.stdout.strip():
        try:
            method = json.loads(status.stdout).get("authMethod")
        except (json.JSONDecodeError, AttributeError):
            method = None
    if method in SUBSCRIPTION_METHODS:
        checks.append(Check("Claude Code", "ok",
                            f"{version}, signed in with a subscription ({method})",
                            required=False))
    elif method in (None, "none") or (status and status.returncode != 0):
        checks.append(Check("Claude Code", "warn",
                            f"{version}, not signed in: AI review will be skipped",
                            "run `claude auth login` and choose your Claude account",
                            required=False))
    else:
        checks.append(Check("Claude Code", "warn",
                            f"{version}, signed in with {method}, which bills an API "
                            "or cloud account. Jarvis won't use it for AI review",
                            "run `claude auth login` and choose your Claude "
                            "subscription; remove apiKeyHelper or API keys from "
                            "your Claude settings", required=False))
    set_vars = [v for v in BILLING_VARS if os.environ.get(v)]
    if set_vars:
        checks.append(Check(
            "Billing variables", "warn",
            f"{', '.join(set_vars)} set in your shell. Jarvis removes them from "
            "its own Claude calls, but `--ai-fix` uses ANTHROPIC_API_KEY when you "
            "pass that flag", "unset them if you never want paid API use",
            required=False))
    checks.append(check_claude_user_settings())
    return checks


def claude_settings_file():
    from pathlib import Path
    base = os.environ.get("CLAUDE_CONFIG_DIR") or str(Path.home() / ".claude")
    return Path(base) / "settings.json"


def check_claude_user_settings() -> Check:
    """AI review runs Claude Code with your user settings only (never a
    project's). Your own hooks and plugins would still load, so list them
    by name. Reads settings.json only, never the credentials file."""
    path = claude_settings_file()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Check("Claude user settings", "ok", "none found", required=False)
    hooks = sorted((data.get("hooks") or {}).keys()) if isinstance(data, dict) else []
    plugins = sorted(k for k, v in (data.get("enabledPlugins") or {}).items() if v) \
        if isinstance(data, dict) else []
    helper = isinstance(data, dict) and bool(data.get("apiKeyHelper"))
    if not (hooks or plugins or helper):
        return Check("Claude user settings", "ok", "no hooks, plugins or apiKeyHelper",
                     required=False)
    parts = ([f"hooks for {', '.join(hooks)}"] if hooks else []) + \
        ([f"plugins {', '.join(plugins)}"] if plugins else []) + \
        (["apiKeyHelper (AI review will refuse to run)"] if helper else [])
    return Check("Claude user settings", "warn",
                 "these load during AI review (tools stay disabled): " + "; ".join(parts),
                 "review them in your Claude settings if you didn't add them yourself",
                 required=False)


def run(settings: Settings) -> list[Check]:
    checks = [check_python(), check_git()]
    rt_check, runtime = check_runtime(settings)
    checks += [rt_check, check_image(settings, runtime), check_workdir(settings),
               check_github(), *check_claude()]
    return checks


MARK = {"ok": "ok  ", "warn": "warn", "fail": "FAIL"}


def render(checks: list[Check]) -> str:
    lines = ["Jarvis doctor", ""]
    for c in checks:
        lines.append(f"  {MARK[c.status]}  {c.name}: {c.detail}")
        if c.fix and c.status != "ok":
            lines.append(f"        fix: {c.fix}")
    must = [c for c in checks if c.status == "fail" and c.required]
    optional = [c for c in checks if c.status != "ok" and not c.required]
    lines.append("")
    if must:
        lines.append(f"{len(must)} problem(s) must be fixed before scanning.")
    else:
        lines.append("Ready to scan.")
    if optional:
        lines.append(f"{len(optional)} optional item(s) noted above.")
    return "\n".join(lines)


def exit_code(checks: list[Check]) -> int:
    return 1 if any(c.status == "fail" and c.required for c in checks) else 0

