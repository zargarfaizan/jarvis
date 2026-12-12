from jarvis.config import ScopeSettings
from jarvis.scope import check


class FakeGitHub:
    def __init__(self, repo=None, files=(), private_reporting=None):
        self._repo = repo
        self._files = set(files)
        self._pr = private_reporting

    def repo(self, name):
        return self._repo

    def file_exists(self, name, path):
        return f"{name}:{path}" in self._files

    def private_reporting_enabled(self, name):
        return self._pr


PUBLIC = {"private": False, "visibility": "public", "archived": False,
          "fork": False, "default_branch": "main", "language": "Python"}


def test_in_scope_with_policy_and_private_reporting():
    gh = FakeGitHub(PUBLIC, {"a/b:SECURITY.md"}, private_reporting=True)
    r = check("a/b", ScopeSettings(), gh)
    assert r.allowed
    assert "security/advisories/new" in r.channel
    assert r.policy_url.endswith("/SECURITY.md")


def test_missing_repo_refused():
    r = check("a/b", ScopeSettings(), FakeGitHub(None))
    assert not r.allowed
    assert "not found" in r.reasons[0]


def test_no_policy_refused_by_default():
    r = check("a/b", ScopeSettings(), FakeGitHub(PUBLIC, private_reporting=False))
    assert not r.allowed
    assert any("security policy" in x for x in r.reasons)


def test_no_policy_allowed_when_configured():
    s = ScopeSettings(require_security_policy=False)
    r = check("a/b", s, FakeGitHub(PUBLIC, private_reporting=True))
    assert r.allowed


def test_org_wide_policy_counts():
    gh = FakeGitHub(PUBLIC, {"a/.github:SECURITY.md"})
    r = check("a/b", ScopeSettings(), gh)
    assert r.allowed
    assert "a/.github" in r.policy_url


def test_archived_fork_and_private_refused():
    meta = {**PUBLIC, "archived": True, "fork": True, "private": True,
            "visibility": "private", "parent": {"full_name": "up/b"}}
    r = check("a/b", ScopeSettings(), FakeGitHub(meta, {"a/b:SECURITY.md"}))
    assert not r.allowed
    text = " ".join(r.reasons)
    assert "archived" in text and "up/b" in text and "not public" in text


def test_denylist_short_circuits():
    s = ScopeSettings(denylist=["a/b"])
    r = check("A/B".lower(), s, FakeGitHub(PUBLIC, {"a/b:SECURITY.md"}))
    assert not r.allowed
    assert "denylist" in r.reasons[0]
