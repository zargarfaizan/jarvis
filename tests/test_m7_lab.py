"""M7: local-lab dynamic validation, with a fake container runtime.

The real thing (images, internal network, ZAP) runs in CI.
"""

import datetime as dt
import json
import subprocess
from pathlib import Path

import pytest

from jarvis import authz, lab

REPO = Path(__file__).resolve().parent.parent


def zap_report(port=8000, extra_host=False):
    inst = lambda path: {"uri": f"http://target:{port}{path}", "method": "GET",  # noqa: E731
                         "evidence": "Set-Cookie: session"}
    alerts = [
        {"pluginid": "10010", "name": "Cookie No HttpOnly Flag", "riskcode": "1",
         "cweid": "1004", "instances": [inst("/account")]},
        {"pluginid": "10021", "name": "X-Content-Type-Options Header Missing",
         "riskcode": "1", "cweid": "693", "instances": [inst("/profile"), inst("/account")]},
        {"pluginid": "10038", "name": "Content Security Policy (CSP) Header Not Set",
         "riskcode": "2", "cweid": "693", "instances": [inst("/profile")]},
    ]
    if extra_host:
        alerts[0]["instances"].append({"uri": "http://example.com/x", "method": "GET"})
    return {"site": [{"@name": f"http://target:{port}", "alerts": alerts}]}


class FakeRuntime:
    """Records every command; plays the lab, ZAP and cleanup."""

    def __init__(self, egress_open=False, zap_fails=False, ready=True):
        self.cmds, self.egress_open, self.zap_fails, self.ready = [], egress_open, zap_fails, ready
        self.running = set()

    def __call__(self, cmd, timeout=600, check=False):
        self.cmds.append(cmd)
        out, rc = "", 0
        if cmd[1] == "run" and "-d" in cmd:
            self.running.add(cmd[cmd.index("--name") + 1])
        elif cmd[1] == "run" and "python3" in cmd:
            code = cmd[-1]
            if "create_connection" in code:
                rc = 1 if self.egress_open else 0
            else:
                rc = 0 if self.ready else 1
        elif cmd[1] == "run" and "zap-baseline.py" in cmd:
            work = next(a.split(":")[0] for a in cmd if a.endswith(":/zap/wrk:rw"))
            if self.zap_fails:
                rc = 3
            else:
                Path(work, "zap.json").write_text(json.dumps(zap_report()))
                rc = 2   # ZAP's exit code when warnings were raised
        elif cmd[1] == "ps":
            out = "\n".join(sorted(self.running))
        elif cmd[1] == "rm":
            self.running -= set(cmd[3:])
        if check and rc:
            raise lab.LabError("failed")
        return subprocess.CompletedProcess(cmd, rc, out, "")

    def find(self, word):
        return [c for c in self.cmds if word in c]


@pytest.fixture
def flask_lab():
    return lab.builtin_labs()["flask-lab"]


def test_builtin_lab_is_found_with_labels(flask_lab):
    exp = json.loads((flask_lab.context / "expected.json").read_text())
    assert flask_lab.target == "lab:flask-lab" and len(exp["cases"]) == 9
    assert {c["vulnerable"] for c in exp["cases"]} == {True, False}


@pytest.mark.parametrize("url", [
    "http://example.com/", "https://target:8000/", "http://target.evil.com/",
    "http://user:pw@target:8000/", "file:///etc/passwd", "http://127.0.0.1:8000/",
])
def test_only_the_lab_target_url_is_accepted(url):
    with pytest.raises(lab.LabError, match="refusing"):
        lab.check_target_url(url)
    lab.check_target_url("http://target:8000/")


def test_a_full_run_stays_inside_the_lab_and_cleans_up(flask_lab, tmp_path):
    rt = FakeRuntime()
    res = lab.run(flask_lab, "docker", tmp_path / "o", run_cmd=rt, log=lambda m: None)
    create = rt.find("create")[0]
    assert create[:3] == ["docker", "network", "create"] and "--internal" in create
    target = next(c for c in rt.cmds if "-d" in c)
    assert "-p" not in target and "--publish" not in target      # never exposed to the host
    assert "--read-only" in target and "--cap-drop" in target
    zap = rt.find("zap-baseline.py")[0]
    assert zap[zap.index("-t") + 1] == "http://target:8000/"
    assert "spider.processForm=false" in zap[-1] and "spider.postForm=false" in zap[-1]
    assert not any("zap-full-scan.py" in c or "zap-api-scan.py" in c for c in rt.cmds)
    net = create[-1]
    assert all(c[c.index("--network") + 1] == net for c in rt.cmds
               if c[1] == "run" and "--network" in c)            # every container on it
    assert res.egress_blocked and res.dropped_other_hosts == 0
    assert res.removed and res.left_running == []
    assert ["docker", "network", "rm", net] in rt.cmds
    s = res.score
    assert s["tp"] == 3 and s["missed"] == ["dyn-framing-allowed", "dyn-reflected-xss"]
    assert s["fp"] == 0 and s["tn"] == 4
    report = (tmp_path / "o" / "lab-report.md").read_text()
    assert "Internet reachable from the lab: no" in report and "no attack" in report


def test_open_egress_refuses_to_scan_and_still_cleans_up(flask_lab, tmp_path):
    rt = FakeRuntime(egress_open=True)
    with pytest.raises(lab.LabError, match="can reach the internet"):
        lab.run(flask_lab, "docker", tmp_path / "o", run_cmd=rt, log=lambda m: None)
    assert not rt.find("zap-baseline.py")
    assert rt.find("rm") and not rt.running
    saved = json.loads((tmp_path / "o" / "lab-results.json").read_text())
    assert saved["egress_blocked"] is False and saved["left_running"] == []


def test_failed_scan_and_ctrl_c_still_clean_up(flask_lab, tmp_path):
    rt = FakeRuntime(zap_fails=True)
    with pytest.raises(lab.LabError, match="no report"):
        lab.run(flask_lab, "docker", tmp_path / "o", run_cmd=rt, log=lambda m: None)
    assert not rt.running

    class Interrupting(FakeRuntime):
        def __call__(self, cmd, **kw):
            if "zap-baseline.py" in cmd:
                raise KeyboardInterrupt
            return super().__call__(cmd, **kw)
    rt2 = Interrupting()
    with pytest.raises(KeyboardInterrupt):
        lab.run(flask_lab, "docker", tmp_path / "o2", run_cmd=rt2, log=lambda m: None)
    assert not rt2.running and rt2.find("rm")


def test_your_own_image_needs_an_engagement(tmp_path):
    rt = FakeRuntime()
    mine = lab.Lab("me/app:1.0", 3000, image="me/app:1.0")
    with pytest.raises(authz.AuthzError):
        lab.run(mine, "docker", tmp_path / "o", run_cmd=rt, log=lambda m: None)
    assert rt.cmds == []                                          # nothing started
    eng = authz.Engagement(id="e1", target="image:me/app:1.0", methods=("dynamic",),
                           expires=dt.date.today() + dt.timedelta(days=7),
                           )
    res = lab.run(mine, "docker", tmp_path / "o", engagements=[eng], run_cmd=rt,
                  log=lambda m: None)
    target = next(c for c in rt.cmds if "-d" in c)
    assert "--read-only" not in target and "me/app:1.0" in target
    assert res.score is None and not rt.find("build")
    expired = authz.Engagement(id="e2", target="image:me/app:1.0", methods=("dynamic",),
                               expires=dt.date.today() - dt.timedelta(days=1),
                               )
    with pytest.raises(authz.AuthzError):
        lab.run(mine, "docker", tmp_path / "o3", engagements=[expired],
                run_cmd=FakeRuntime(), log=lambda m: None)


def test_unknown_lab_is_refused(tmp_path):
    rt = FakeRuntime()
    with pytest.raises(authz.AuthzError):
        lab.run(lab.Lab("nope", 8000, context=tmp_path), "docker", tmp_path / "o",
                run_cmd=rt, log=lambda m: None)
    assert rt.cmds == []


def test_alerts_for_other_hosts_are_dropped_and_counted():
    alerts, dropped = lab.parse_zap(zap_report(extra_host=True), 8000)
    assert dropped == 1 and all(a.path.startswith("/") for a in alerts)
    assert {a.rule for a in alerts} == {"10010", "10021", "10038"}
    alerts, dropped = lab.parse_zap(zap_report(port=9000), 8000)
    assert alerts == [] and dropped == 4


def test_lab_app_has_no_label_words():
    """Like the static fixtures: nothing in the app tells a tool the answer."""
    text = (REPO / "labs" / "flask-lab" / "app.py").read_text().lower()
    assert "vulnerable" not in text and "expected.json" in text   # pointer only
