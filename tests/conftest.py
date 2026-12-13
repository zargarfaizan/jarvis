import shutil
from pathlib import Path

import pytest

from jarvis import sandbox
from jarvis.config import Settings

REPO = Path(__file__).resolve().parent.parent
GOLDEN = REPO / "bench" / "golden" / "python"


@pytest.fixture(autouse=True)
def isolated_user_dirs(tmp_path_factory, monkeypatch):
    """Keep every test away from the real ~/.config, ~/.local/state and
    ~/.cache: Jarvis writes engagements, the audit log and caches there."""
    base = tmp_path_factory.mktemp("xdg")
    for var in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(var, str(base / var.lower()))
    return base


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A copy of the Python fixture app and a fake container runtime that
    replays the real recorded scanner output."""
    src = tmp_path / "app"
    shutil.copytree(REPO / "bench" / "fixtures" / "python", src)
    (src / "expected.json").unlink()
    settings = Settings()
    settings.workdir = tmp_path / "work"
    state = {"runs": [], "interrupt": None,
             "versions": {"semgrep": "1", "quick_rules": 10, "gitleaks": "8.30.1"}}
    monkeypatch.setattr(sandbox, "detect_runtime", lambda pref: "docker")
    monkeypatch.setattr(sandbox, "image_exists", lambda rt, img: True)
    monkeypatch.setattr(sandbox, "image_info",
                        lambda rt, s: sandbox.ImageInfo("sha256:img", dict(state["versions"])))
    monkeypatch.setattr(sandbox, "kill_run", lambda rt, rid: [])

    def fake_run(runtime, sb, src_dir, scans_dir, argv, online=False, metrics_name=None,
                 **kw):
        name = argv[0]
        state["runs"].append({"name": name, "argv": argv})
        if state["interrupt"] == name:
            raise KeyboardInterrupt
        out = {"semgrep": "semgrep.json", "bandit": "bandit.json",
               "osv-scanner": "osv.json", "gitleaks": "gitleaks.json"}[name]
        if (GOLDEN / out).exists():
            shutil.copy(GOLDEN / out, scans_dir / out)
        else:
            (scans_dir / out).write_text("[]" if name == "gitleaks" else '{"results": []}')
        return sandbox.RunResult(1 if name == "bandit" else 0, "", "")

    monkeypatch.setattr(sandbox, "run", fake_run)
    return src, settings, state
