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
                  metrics_name: str | None = None) -> list[str]:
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
    ]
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
        metrics_name: str | None = None) -> RunResult:
    cmd = build_command(runtime, settings, src, out, argv, online, metrics_name)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=settings.timeout_seconds)
        return RunResult(p.returncode, p.stdout, p.stderr)
    except subprocess.TimeoutExpired as e:
        return RunResult(-1, e.stdout or "", e.stderr or "", timed_out=True)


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
