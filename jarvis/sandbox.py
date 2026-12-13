"""Run scanners inside a locked-down container, never on the host.

Two network modes:
- offline  (default): `--network none`. Used for all static analysis.
- online:  network allowed, used only by the dependency auditor, which
           reads lockfiles to look up known-vulnerable versions. It never
           installs packages or runs the project's code.

In both modes the source is mounted read-only, the container filesystem
is read-only, all Linux capabilities are dropped, privilege escalation
is blocked, and memory, CPU and process counts are limited.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from jarvis.config import SandboxSettings
from jarvis.errors import JarvisError


class SandboxError(JarvisError):
    pass


@dataclass
class RunResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


@dataclass
class ImageInfo:
    id: str | None = None
    # Tool and rule versions baked in at build time. None for images built
    # before Jarvis recorded them; those also lack the metrics wrapper.
    versions: dict | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def has_wrapper(self) -> bool:
        return self.versions is not None


def detect_runtime(preference: str = "auto") -> str:
    candidates = ["docker", "podman"] if preference == "auto" else [preference]
    for name in candidates:
        if shutil.which(name) is None:
            continue
        try:
            ok = subprocess.run([name, "info"], capture_output=True,
                                timeout=20).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        if ok:
            return name
    raise SandboxError(
        "no working container runtime found",
        "install Docker or Podman and make sure it is running (Jarvis never "
        "runs scanners directly on your machine); `jarvis doctor` shows details")


def build_command(runtime: str, settings: SandboxSettings, src: Path,
                  out: Path, argv: list[str], online: bool = False,
                  metrics_name: str | None = None, run_id: str | None = None,
                  mounts: list[tuple[Path, str, str]] | None = None,
                  env: dict[str, str] | None = None) -> list[str]:
    """The full `docker run` / `podman run` command for one scanner."""
    cmd = [
        runtime, "run", "--rm",
        "--network", "bridge" if online else "none",
        "--read-only",
        "--tmpfs", "/tmp:rw,size=1g",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "512",
        "--memory", settings.memory,
        "--cpus", str(settings.cpus),
        "--env", "HOME=/tmp",
        "--env", "SEMGREP_SEND_METRICS=off",
        "--env", "SEMGREP_ENABLE_VERSION_CHECK=0",
        "--workdir", "/src",
        "-v", f"{src.resolve()}:/src:ro",
        "-v", f"{out.resolve()}:/out:rw",
        "--label", "jarvis=1",
    ]
    if run_id:
        # Lets an emergency stop find and kill exactly this run's containers.
        cmd += ["--label", f"jarvis.run={run_id}"]
    for host, container, mode in mounts or []:
        if mode not in ("ro", "rw"):
            raise ValueError("mount mode must be ro or rw")
        cmd += ["-v", f"{Path(host).resolve()}:{container}:{mode}"]
    for key, value in (env or {}).items():
        cmd += ["--env", f"{key}={value}"]
    if hasattr(os, "getuid"):
        cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
    if runtime == "podman":
        cmd += ["--userns", "keep-id"]
    if metrics_name:
        # The in-image wrapper writes /out/<name>.metrics.json afterwards.
        argv = ["jarvis-run", metrics_name, *argv]
    cmd += [settings.image, *argv]
    return cmd


def run(runtime: str, settings: SandboxSettings, src: Path, out: Path,
        argv: list[str], online: bool = False,
        metrics_name: str | None = None, *, decision=None, log=None,
        run_id: str | None = None, mounts=None, env=None) -> RunResult:
    """Start one scanner container. Refuses unless `decision` is an allow
    decision for the right method (dependency for online scanners, static
    otherwise), and records the full command in the audit log first."""
    needed = "dependency" if online else "static"
    if decision is None or not decision.allowed or decision.method != needed:
        from jarvis.authz import AuthzError
        raise AuthzError(f"refusing to start a container without an allow "
                         f"decision for {needed}",
                         "this is a bug in the caller; please report it")
    cmd = build_command(runtime, settings, src, out, argv, online, metrics_name,
                        run_id, mounts, env)
    if log is not None:
        log.write("container", target=decision.target, method=needed,
                  run_id=run_id, network="bridge" if online else "none",
                  command=cmd)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=settings.timeout_seconds)
        return RunResult(p.returncode, p.stdout, p.stderr)
    except subprocess.TimeoutExpired as e:
        return RunResult(-1, e.stdout or "", e.stderr or "", timed_out=True)


def kill_run(runtime: str, run_id: str) -> list[str]:
    """Stop every container started for `run_id` (emergency stop)."""
    p = subprocess.run([runtime, "ps", "-q", "--filter", f"label=jarvis.run={run_id}"],
                       capture_output=True, text=True)
    ids = p.stdout.split()
    if ids:
        subprocess.run([runtime, "kill", *ids], capture_output=True)
    return ids


def image_info(runtime: str, settings: SandboxSettings) -> ImageInfo:
    """Image id and baked-in versions. Reading the versions starts one
    short container with no network and no mounts."""
    info = ImageInfo()
    p = subprocess.run([runtime, "image", "inspect", "--format", "{{.Id}}",
                        settings.image], capture_output=True, text=True)
    if p.returncode == 0:
        info.id = p.stdout.strip() or None
    p = subprocess.run([runtime, "run", "--rm", "--network", "none",
                        "--read-only", "--cap-drop", "ALL",
                        "--security-opt", "no-new-privileges",
                        settings.image, "cat", "/etc/jarvis/versions.json"],
                       capture_output=True, text=True, timeout=60)
    if p.returncode == 0:
        try:
            info.versions = json.loads(p.stdout)
        except json.JSONDecodeError:
            info.notes.append("scanner image has an unreadable versions file")
    else:
        info.notes.append("scanner image predates version and resource "
                          "tracking; run `jarvis setup` to rebuild it")
    return info


def image_exists(runtime: str, image: str) -> bool:
    return subprocess.run([runtime, "image", "inspect", image],
                          capture_output=True).returncode == 0


def build_image(runtime: str, image: str, context: Path) -> None:
    p = subprocess.run([runtime, "build", "-t", image, "-f",
                        str(context / "Dockerfile.scanner"), str(context)])
    if p.returncode != 0:
        raise SandboxError(f"building {image} failed",
                           "check the build output above; a network problem "
                           "while downloading tools is the usual cause")
