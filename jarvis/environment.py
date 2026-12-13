"""What produced a result: enough to reproduce it or explain a difference.

Recorded with every assessment (summary.json) and every benchmark run:
the Jarvis commit, scanner and rule versions, the exact scanner commands,
the settings that affect results, and the machine and container runtime.

Nothing here identifies the user: no hostname, username, paths outside
the project, or environment variables.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

from jarvis import __version__

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _out(cmd: list[str], cwd: Path | None = None, timeout: int = 15) -> str | None:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout.strip() if p.returncode == 0 and p.stdout.strip() else None


def jarvis_source() -> dict:
    """Commit of the Jarvis checkout, and whether it had local changes."""
    if not (PROJECT_ROOT / ".git").exists():
        return {"version": __version__, "commit": None, "dirty": None}
    git = ["git", "-c", "core.hooksPath=/dev/null", "-C", str(PROJECT_ROOT)]
    commit = _out(git + ["rev-parse", "HEAD"])
    status = _out(git + ["status", "--porcelain", "--untracked-files=no"])
    return {"version": __version__, "commit": commit,
            "dirty": bool(status) if commit else None}


def memory_bytes() -> int | None:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        pass
    if sys.platform == "darwin":
        out = _out(["sysctl", "-n", "hw.memsize"])
        return int(out) if out and out.isdigit() else None
    return None


def runtime_info(runtime: str | None) -> dict:
    if not runtime:
        return {"name": None, "version": None, "platform": None}
    fmt = "{{.Server.Version}}" if runtime == "docker" else "{{.Version}}"
    return {"name": runtime,
            "version": _out([runtime, "version", "--format", fmt]),
            "platform": _out([runtime, "info", "--format",
                              "{{.OperatingSystem}}"])}


def config_snapshot(settings, commands: dict[str, list[str]]) -> dict:
    """Settings that can change results, plus the exact scanner commands."""
    sb = settings.sandbox
    snap = {"sandbox": {"image": sb.image, "memory": sb.memory, "cpus": str(sb.cpus),
                        "timeout_seconds": sb.timeout_seconds},
            "scanner_commands": commands}
    snap["hash"] = hashlib.sha256(json.dumps(snap, sort_keys=True).encode()).hexdigest()[:16]
    return snap


def collect(runtime: str | None, settings, image=None,
            commands: dict[str, list[str]] | None = None) -> dict:
    from jarvis import cwe, findings  # local import: avoids a cycle at load time
    return {
        "jarvis": jarvis_source(),
        "machine": {"os": platform.system(), "os_release": platform.release(),
                    "arch": platform.machine(), "cpus": os.cpu_count(),
                    "memory_bytes": memory_bytes(),
                    "python": platform.python_version()},
        "container_runtime": runtime_info(runtime),
        "scanner_image": {"id": getattr(image, "id", None),
                          "versions": getattr(image, "versions", None)},
        "config": config_snapshot(settings, commands or {}),
        "models": {"issue_model": findings.MODEL_VERSION,
                   "cwe_reference": cwe.VERSION},
    }


def describe(env: dict | None) -> list[str]:
    """Short human-readable lines for reports."""
    if not env:
        return ["Environment: not recorded (results from an older Jarvis)"]
    j, m = env.get("jarvis", {}), env.get("machine", {})
    rt, img = env.get("container_runtime", {}), env.get("scanner_image", {})
    v = img.get("versions") or {}
    commit = (j.get("commit") or "unknown")[:12] + (" (with local changes)"
                                                     if j.get("dirty") else "")
    mem = m.get("memory_bytes")
    return [
        f"Jarvis {j.get('version')} at {commit}",
        f"Scanners: semgrep {v.get('semgrep', '?')}, bandit {v.get('bandit', '?')}, "
        f"osv-scanner {v.get('osv-scanner', '?')}, rules "
        f"{str(v.get('semgrep-rules', '?'))[:12]}; image {str(img.get('id') or '?')[:19]}",
        f"Runtime: {rt.get('name') or 'none'} {rt.get('version') or ''} "
        f"({rt.get('platform') or 'unknown platform'})".replace("  ", " "),
        f"Machine: {m.get('os')} {m.get('arch')}, {m.get('cpus')} CPUs, "
        f"{round(mem / 2**30, 1) if mem else '?'} GB, Python {m.get('python')}",
        f"Config hash: {env.get('config', {}).get('hash')}",
    ]

