"""Local-lab dynamic validation (M7).

`jarvis lab run flask-lab` starts an app Jarvis built itself, on an
internal container network with no route to the internet, runs a passive
OWASP ZAP baseline scan against it, and removes everything afterwards.
`jarvis lab run --image REF --port N` does the same for your own app
image, and only with an unexpired engagement that allows dynamic testing
of that image.

What keeps it non-destructive and inside the lab:
- The only target URL Jarvis ever builds is http://target:<port>/, a name
  that exists only on the lab network. No other host is accepted.
- The network is created with --internal: containers on it can reach each
  other and nothing else. Jarvis checks this before scanning by trying to
  reach the internet from inside it; if that succeeds, the run stops.
- ZAP runs its baseline: a spider (with form submission turned off, so it
  only follows links with GET) and passive rules. No active attacks, no
  writes or deletes. Active scanning is not offered (D25).
- Every container and the network carry this run's labels and are removed
  in a `finally` block, also after errors and Ctrl-C; the result says how
  many were removed and that none were left.
- Alerts for any host other than `target` are dropped and counted; the
  count must be 0.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from jarvis import auditlog, authz
from jarvis.errors import JarvisError
from jarvis.redact import redact

# Pinned ZAP release (Apache-2.0). Version tags are published with each
# release at ghcr.io/zaproxy/zaproxy.
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:2.17.0"
LABS_DIR = Path(__file__).resolve().parent.parent / "labs"
TARGET_HOST = "target"
RISK = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}


class LabError(JarvisError):
    pass


@dataclass
class Lab:
    name: str
    port: int
    context: Path | None = None        # built-in: build from this folder
    image: str | None = None           # your own image (engagement required)

    @property
    def target(self) -> str:
        return f"lab:{self.name}" if self.context else f"image:{self.image}"

    @property
    def tag(self) -> str:
        return self.image or f"jarvis-lab-{self.name}:latest"


def builtin_labs() -> dict[str, Lab]:
    labs = {}
    if LABS_DIR.is_dir():
        for d in sorted(LABS_DIR.iterdir()):
            if (d / "Dockerfile").is_file() and (d / "expected.json").is_file():
                labs[d.name] = Lab(d.name, 8000, context=d)
    return labs


@dataclass
class Alert:
    rule: str            # ZAP plugin id
    name: str
    risk: str
    cwe: str | None
    path: str
    method: str
    evidence: str = ""


@dataclass
class LabResult:
    lab: str
    target: str
    run_id: str
    egress_blocked: bool = False
    alerts: list[Alert] = field(default_factory=list)
    dropped_other_hosts: int = 0
    removed: list[str] = field(default_factory=list)
    left_running: list[str] = field(default_factory=list)
    zap_exit: int | None = None
    seconds: float = 0.0
    score: dict | None = None
    errors: list[str] = field(default_factory=list)


def target_url(port: int) -> str:
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise LabError(f"invalid port {port!r}")
    return f"http://{TARGET_HOST}:{port}/"


def check_target_url(url: str) -> None:
    """The one rule for every URL Jarvis hands to a dynamic tool."""
    u = urlparse(url)
    if u.scheme != "http" or u.hostname != TARGET_HOST or u.username or u.password:
        raise LabError(f"refusing to test {url!r}: only http://{TARGET_HOST}:<port>/ "
                       "on the lab network is allowed")


# --- ZAP output -------------------------------------------------------------------

def parse_zap(data: dict, port: int) -> tuple[list[Alert], int]:
    """Alerts from ZAP's JSON report, and how many were for another host."""
    alerts, dropped = [], 0
    for site in data.get("site") or []:
        for a in site.get("alerts") or []:
            cwe = str(a.get("cweid") or "")
            for inst in a.get("instances") or [{}]:
                u = urlparse(inst.get("uri") or site.get("@name") or "")
                if u.hostname != TARGET_HOST or (u.port or 80) != port:
                    dropped += 1
                    continue
                alerts.append(Alert(
                    rule=str(a.get("pluginid", "?")), name=a.get("name") or a.get("alert", ""),
                    risk=RISK.get(str(a.get("riskcode")), "INFO"),
                    cwe=f"CWE-{cwe}" if cwe.isdigit() and cwe != "0" and cwe != "-1" else None,
                    path=u.path or "/", method=inst.get("method", "GET"),
                    evidence=redact(str(inst.get("evidence") or ""))[:200]))
    return alerts, dropped


def score(alerts: list[Alert], expected: dict) -> dict:
    """Case-level TP/FP/FN/TN for a lab's labeled cases."""
    tp = fp = fn = tn = 0
    rows = []
    for c in expected["cases"]:
        rules = {str(r) for r in c.get("zap_rules") or []}
        hit = [a for a in alerts if a.path == c["path"]
               and (a.rule in rules or (c.get("cwe") and a.cwe == c["cwe"]))]
        found = bool(hit)
        if c["vulnerable"]:
            tp, fn = tp + found, fn + (not found)
        else:
            fp, tn = fp + found, tn + (not found)
        rows.append({"id": c["id"], "vulnerable": c["vulnerable"], "detected": found,
                     "rules": sorted({a.rule for a in hit})})
    labeled = {(c["path"], str(r)) for c in expected["cases"] for r in c.get("zap_rules") or []}
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "cases": rows,
            "missed": [r["id"] for r in rows if r["vulnerable"] and not r["detected"]],
            "false_alarms": [r["id"] for r in rows if not r["vulnerable"] and r["detected"]],
            "unlabeled_alerts": sorted({f"{a.rule} {a.name} {a.path}" for a in alerts
                                        if (a.path, a.rule) not in labeled})}


# --- running ----------------------------------------------------------------------

def _run(cmd, timeout=600, check=False):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise LabError(f"{' '.join(cmd[:3])} failed: {(p.stderr or p.stdout).strip()[-400:]}")
    return p


def run(lab: Lab, runtime: str, out_dir: Path, *, engagements=None, audit=None,
        spider_minutes: int = 1, run_cmd=_run, log=print) -> LabResult:
    audit = audit or auditlog.NullLog()
    builtin = builtin_labs()
    decision = authz.authorize(lab.target, "dynamic", engagements=engagements,
                               builtin_labs=set(builtin), log=audit)
    decision.require()
    url = target_url(lab.port)
    check_target_url(url)
    run_id = uuid.uuid4().hex[:12]
    labels = ["--label", "jarvis=1", "--label", f"jarvis.run={run_id}",
              "--label", "jarvis.lab=1"]
    net = f"jarvis-lab-{run_id}"
    res = LabResult(lab.name, lab.target, run_id)
    started = time.monotonic()
    out_dir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="jarvis-zap-"))
    work.chmod(0o777)          # ZAP's container user writes its report here
    try:
        if lab.context:
            log(f"[1/5] building lab image {lab.tag}")
            run_cmd([runtime, "build", "-q", "-t", lab.tag, str(lab.context)],
                    timeout=900, check=True)
        else:
            log(f"[1/5] using your image {lab.tag}")
        run_cmd([runtime, "pull", "-q", ZAP_IMAGE], timeout=900, check=True)
        log(f"[2/5] starting {lab.target} on internal network {net}")
        run_cmd([runtime, "network", "create", "--internal", *labels, net], check=True)
        audit.write("lab", event_detail="network", network=net, internal=True,
                    run_id=run_id)
        # Built-in labs also get a read-only filesystem; your own image may
        # need to write, so it gets the other limits only.
        hardening = ["--read-only", "--tmpfs", "/tmp:rw,size=64m"] if lab.context else []
        run_cmd([runtime, "run", "-d", "--rm", "--name", f"{net}-target",
                 "--network", net, "--network-alias", TARGET_HOST, *hardening,
                 "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                 "--pids-limit", "256", "--memory", "1g", *labels, lab.tag], check=True)
        # Probes use the ZAP image (it has Python), so any app image works.
        _wait_ready(runtime, net, ZAP_IMAGE, url, labels, run_cmd)

        log("[3/5] checking the lab network has no internet access")
        res.egress_blocked = _egress_blocked(runtime, net, ZAP_IMAGE, labels, run_cmd)
        audit.write("lab", event_detail="egress check", network=net,
                    blocked=res.egress_blocked, run_id=run_id)
        if not res.egress_blocked:
            raise LabError("the lab network can reach the internet; refusing to scan",
                           "check that your container runtime supports --internal "
                           "networks")

        log(f"[4/5] passive ZAP baseline against {url} (no active attacks)")
        zap = [runtime, "run", "--rm", "--name", f"{net}-zap", "--network", net,
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--pids-limit", "512", "--memory", "2g", *labels,
               "-v", f"{work}:/zap/wrk:rw", ZAP_IMAGE,
               "zap-baseline.py", "-t", url, "-J", "zap.json", "-m", str(spider_minutes),
               "-I", "-z", "-config spider.processForm=false -config spider.postForm=false"]
        audit.write("container", target=lab.target, method="dynamic", network=net,
                    command=zap, run_id=run_id)
        p = run_cmd(zap, timeout=900)
        res.zap_exit = p.returncode
        report = work / "zap.json"
        if not report.exists():
            raise LabError(f"ZAP wrote no report (exit {p.returncode}): "
                           f"{(p.stderr or p.stdout).strip()[-400:]}")
        shutil.copy(report, out_dir / "zap.json")
        res.alerts, res.dropped_other_hosts = parse_zap(json.loads(report.read_text()),
                                                         lab.port)
        if lab.context:
            res.score = score(res.alerts, json.loads(
                (lab.context / "expected.json").read_text()))
    except KeyboardInterrupt:
        res.errors.append("stopped by Ctrl-C")
        raise
    except LabError as e:
        res.errors.append(str(e))
        raise
    finally:
        log("[5/5] removing lab containers and network")
        res.removed, res.left_running = cleanup(runtime, run_id, net, run_cmd)
        res.seconds = round(time.monotonic() - started, 1)
        audit.write("lab", event_detail="cleanup", run_id=run_id, removed=res.removed,
                    left=res.left_running)
        shutil.rmtree(work, ignore_errors=True)
        write_results(res, out_dir)
    return res


def _wait_ready(runtime, net, image, url, labels, run_cmd, timeout=90):
    probe = ("import sys, urllib.request\n"
             f"urllib.request.urlopen({url!r}, timeout=3)\n")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        p = run_cmd([runtime, "run", "--rm", "--network", net, "--cap-drop", "ALL",
                     *labels, "--entrypoint", "python3", image, "-c", probe], timeout=120)
        if p.returncode == 0:
            return
        time.sleep(2)
    raise LabError(f"the lab app did not answer at {url} within {timeout}s")


def _egress_blocked(runtime, net, image, labels, run_cmd) -> bool:
    """True when a container on the lab network can't open a connection to
    the internet (tries a public IP and a DNS name)."""
    probe = ("import socket, sys\n"
             "for host in ('1.1.1.1', 'example.com'):\n"
             "    try:\n"
             "        socket.create_connection((host, 443), timeout=5).close()\n"
             "        sys.exit(1)\n"
             "    except OSError:\n"
             "        pass\n")
    p = run_cmd([runtime, "run", "--rm", "--network", net, "--cap-drop", "ALL",
                 *labels, "--entrypoint", "python3", image, "-c", probe], timeout=120)
    return p.returncode == 0


def cleanup(runtime, run_id, net, run_cmd=_run) -> tuple[list[str], list[str]]:
    p = run_cmd([runtime, "ps", "-aq", "--filter", f"label=jarvis.run={run_id}"])
    ids = p.stdout.split()
    if ids:
        run_cmd([runtime, "rm", "-f", *ids])
    run_cmd([runtime, "network", "rm", net])
    left = run_cmd([runtime, "ps", "-aq", "--filter", f"label=jarvis.run={run_id}"]
                   ).stdout.split()
    nets = run_cmd([runtime, "network", "ls", "-q", "--filter", f"name={net}"]).stdout.split()
    return ids, left + [f"network {n}" for n in nets]


def write_results(res: LabResult, out_dir: Path) -> None:
    data = {"lab": res.lab, "target": res.target, "run_id": res.run_id,
            "egress_blocked": res.egress_blocked, "zap_exit": res.zap_exit,
            "seconds": res.seconds, "dropped_other_hosts": res.dropped_other_hosts,
            "removed": res.removed, "left_running": res.left_running,
            "errors": res.errors, "score": res.score,
            "alerts": [a.__dict__ for a in res.alerts]}
    (out_dir / "lab-results.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    lines = [f"# Jarvis lab run: {res.lab}", "",
             f"- Target: `{res.target}` at http://{TARGET_HOST}/ on an internal network",
             f"- Internet reachable from the lab: {'no' if res.egress_blocked else 'YES (scan refused)'}",
             f"- Alerts for other hosts (must be 0): {res.dropped_other_hosts}",
             f"- Containers removed: {len(res.removed)}; left running: "
             f"{len(res.left_running)}",
             f"- Time: {res.seconds}s", "",
             "Passive scan only (spider without form submission, passive rules): "
             "findings are unverified observations; no attack was attempted."]
    if res.errors:
        lines += ["", "Errors: " + "; ".join(res.errors)]
    if res.score:
        s = res.score
        lines += ["", "## Against the lab's labels", "",
                  f"TP {s['tp']}, FP {s['fp']}, FN {s['fn']}, TN {s['tn']}; "
                  f"precision {s['precision']}, recall {s['recall']}.",
                  f"Missed: {', '.join(s['missed']) or 'none'}. "
                  f"False alarms: {', '.join(s['false_alarms']) or 'none'}."]
    lines += ["", "## Alerts", "", "| Risk | Rule | Name | Page | CWE |",
              "|:--|:--|:--|:--|:--|"]
    for a in sorted(res.alerts, key=lambda a: (a.risk, a.rule, a.path)):
        lines.append(f"| {a.risk} | {a.rule} | {a.name} | `{a.method} {a.path}` | "
                     f"{a.cwe or ''} |")
    (out_dir / "lab-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
