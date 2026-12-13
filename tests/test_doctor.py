"""`jarvis doctor` and error messages, with faked tools."""

import json
import subprocess

import pytest

from jarvis import cli, doctor, sandbox
from jarvis.config import Settings


@pytest.fixture
def tools(monkeypatch, tmp_path):
    """Fake environment: which() and subprocess.run() answer from `state`."""
    state = {"which": {"git", "docker", "claude"}, "runtime_ok": True,
             "image": True, "versions": {"semgrep": "1.0", "bandit": "1.7",
                                         "osv-scanner": "2.0", "semgrep-rules": "abc"},
             "auth": {"loggedIn": True, "authMethod": "claude.ai",
                      "email": "person@example.com", "orgName": "Org"},
             "calls": []}

    monkeypatch.setattr(doctor.shutil, "which",
                        lambda n: f"/usr/bin/{n}" if n in state["which"] else None)

    def fake_run(cmd, **kw):
        state["calls"].append((cmd, kw))
        if cmd[:2] == ["claude", "--version"]:
            return subprocess.CompletedProcess(cmd, 0, "2.1.400 (Claude Code)\n", "")
        if cmd[:3] == ["claude", "auth", "status"]:
            a = state["auth"]
            return subprocess.CompletedProcess(cmd, 0 if a.get("loggedIn") else 1,
                                               json.dumps(a), "")
        if cmd[:2] == ["git", "--version"]:
            return subprocess.CompletedProcess(cmd, 0, "git version 2.43\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(doctor.subprocess, "run", fake_run)

    def detect(pref):
        if not state["runtime_ok"]:
            raise sandbox.SandboxError("no runtime")
        return "docker"

    monkeypatch.setattr(doctor.sandbox, "detect_runtime", detect)
    monkeypatch.setattr(doctor.sandbox, "image_exists", lambda rt, img: state["image"])
    monkeypatch.setattr(doctor.sandbox, "image_info", lambda rt, s: sandbox.ImageInfo(
        "sha256:x", state["versions"]))
    monkeypatch.setattr(doctor, "find_token", lambda: "t")
    for v in doctor.BILLING_VARS:
        monkeypatch.delenv(v, raising=False)
    settings = Settings()
    settings.workdir = tmp_path / "work"
    return state, settings


def by_name(checks):
    return {c.name: c for c in checks}


def test_all_good(tools):
    state, settings = tools
    checks = doctor.run(settings)
    assert all(c.status == "ok" for c in checks), doctor.render(checks)
    assert doctor.exit_code(checks) == 0
    assert "Ready to scan." in doctor.render(checks)


def test_auth_status_details_are_never_printed(tools):
    state, settings = tools
    text = doctor.render(doctor.run(settings))
    assert "person@example.com" not in text and "Org" not in text
    assert "claude.ai" in text


def test_claude_runs_from_empty_folder_without_billing_vars(tools, monkeypatch):
    state, settings = tools
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x" * 20)
    monkeypatch.setenv("CLAUDE_CODE_USE_BEDROCK", "1")
    doctor.run(settings)
    claude_calls = [(c, kw) for c, kw in state["calls"] if c[0] == "claude"]
    assert claude_calls
    for cmd, kw in claude_calls:
        assert "ANTHROPIC_API_KEY" not in kw["env"]
        assert "CLAUDE_CODE_USE_BEDROCK" not in kw["env"]
        assert "jarvis-doctor-" in kw["cwd"]          # an empty temp folder
    assert ["claude", "auth", "status"] in [c for c, _ in claude_calls]


def test_billing_vars_warn_but_do_not_fail(tools, monkeypatch):
    state, settings = tools
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x" * 20)
    checks = by_name(doctor.run(settings))
    assert checks["Billing variables"].status == "warn"
    assert "ANTHROPIC_API_KEY" in checks["Billing variables"].detail
    assert "x" * 20 not in doctor.render(list(checks.values()))


@pytest.mark.parametrize("method", ["api_key", "api_key_helper", "third_party"])
def test_paid_auth_methods_are_flagged(tools, method):
    state, settings = tools
    state["auth"] = {"loggedIn": True, "authMethod": method}
    c = by_name(doctor.run(settings))["Claude Code"]
    assert c.status == "warn" and "won't use it" in c.detail and not c.required


def test_claude_missing_or_logged_out_is_optional(tools):
    state, settings = tools
    state["which"].discard("claude")
    checks = doctor.run(settings)
    assert by_name(checks)["Claude Code"].status == "warn"
    assert doctor.exit_code(checks) == 0          # R7: works without Claude
    state["which"].add("claude")
    state["auth"] = {"loggedIn": False, "authMethod": "none"}
    c = by_name(doctor.run(settings))["Claude Code"]
    assert "not signed in" in c.detail and "claude auth login" in c.fix


def test_runtime_installed_but_stopped(tools):
    state, settings = tools
    state["runtime_ok"] = False
    checks = by_name(doctor.run(settings))
    assert checks["Container runtime"].status == "fail"
    assert "start docker" in checks["Container runtime"].fix
    assert checks["Scanner image"].status == "fail"
    assert doctor.exit_code(list(checks.values())) == 1


def test_no_runtime_at_all(tools):
    state, settings = tools
    state["runtime_ok"] = False
    state["which"].discard("docker")
    c = by_name(doctor.run(settings))["Container runtime"]
    assert "install Docker" in c.fix


def test_missing_and_outdated_image(tools):
    state, settings = tools
    state["image"] = False
    c = by_name(doctor.run(settings))["Scanner image"]
    assert c.status == "fail" and "jarvis setup" in c.fix
    state["image"], state["versions"] = True, None
    c = by_name(doctor.run(settings))["Scanner image"]
    assert c.status == "warn" and "rebuild" in c.fix


def test_unwritable_workdir(tools, tmp_path):
    state, settings = tools
    blocker = tmp_path / "file"
    blocker.write_text("x")
    settings.workdir = blocker / "work"     # parent is a file: can't create
    c = by_name(doctor.run(settings))["Work folder"]
    assert c.status == "fail" and "workdir" in c.fix


def test_missing_git_fails(tools):
    state, settings = tools
    state["which"].discard("git")
    assert by_name(doctor.run(settings))["Git"].status == "fail"


def test_cli_doctor_exit_code(tools, capsys, monkeypatch):
    state, settings = tools
    monkeypatch.setattr(cli.config, "load", lambda p: settings)
    assert cli.main(["doctor"]) == 0
    state["runtime_ok"] = False
    assert cli.main(["doctor"]) == 1
    assert "must be fixed" in capsys.readouterr().out


# --- error messages ------------------------------------------------------

def test_errors_print_what_and_how_to_fix(capsys, tmp_path):
    assert cli.main(["audit", str(tmp_path / "missing")]) == 2
    err = capsys.readouterr().err
    assert "error:" in err and "fix:" in err and "Traceback" not in err


def test_bad_config_is_explained(tmp_path, capsys):
    cfg = tmp_path / "jarvis.toml"
    cfg.write_text("[sandbox]\nruntime = 'host'\n")
    assert cli.main(["-c", str(cfg), "doctor"]) == 2
    err = capsys.readouterr().err
    assert "config:" in err and "jarvis.example.toml" in err


def test_debug_shows_the_traceback(tmp_path):
    from jarvis.errors import JarvisError
    with pytest.raises(JarvisError):
        cli.main(["--debug", "audit", str(tmp_path / "missing")])
