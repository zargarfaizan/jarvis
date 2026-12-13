"""Authorization: the single place that decides whether Jarvis may act.

Every scan, container start and AI request needs an allow decision from
`authorize()` first. The AI never sees or influences this code.

Methods:
- static      read source code (scanners with no network)
- dependency  look up the project's dependencies in a vulnerability database
- dynamic     send traffic to a running application

Who may do what, fail-closed:

| Target                        | static, dependency                         | dynamic |
|:--|:--|:--|
| public GitHub repo (`scan`)   | if the public-source scope check passes,   | never: Jarvis does not test live systems |
|                               | or an unexpired engagement allows it       | |
| local folder (`audit`)        | yes: reading code already on your disk     | no |
| built-in lab (`lab:<name>`)   | no                                         | yes: intentionally vulnerable app on an isolated network |
| your app image (`image:<ref>`)| no                                         | only with an unexpired engagement that allows `dynamic` |

Anything on the denylist, unknown, or covered only by an expired
engagement is refused, with the reason.

Engagements live in `engagements.toml` in the user's config folder (see
`jarvis init`). Changes to that file are recorded in the audit log with
the old and new values.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from jarvis import auditlog
from jarvis.errors import JarvisError

METHODS = ("static", "dependency", "dynamic")
TARGET_KINDS = ("github", "local", "lab", "image")


class AuthzError(JarvisError):
    pass


@dataclass(frozen=True)
class Engagement:
    id: str
    target: str               # "github:owner/repo", "image:ref", "lab:name", "local:/path"
    methods: tuple[str, ...]
    expires: dt.date
    reference: str = ""
    notes: str = ""


@dataclass
class Decision:
    allowed: bool
    target: str
    method: str
    basis: str = ""                      # why it was allowed
    reasons: list[str] = field(default_factory=list)   # why it was refused
    engagement: str | None = None

    def require(self) -> "Decision":
        if not self.allowed:
            raise AuthzError(
                f"not authorized: {self.method} on {self.target}: "
                + "; ".join(self.reasons),
                "add an engagement for this target and method in "
                "engagements.toml (see `jarvis init`), or use a target you "
                "own or a built-in lab")
        return self


# --- engagements ---------------------------------------------------------

def _date(value, where: str) -> dt.date:
    if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
        return value
    if isinstance(value, dt.datetime):
        return value.date()
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError:
        raise AuthzError(f"{where}: expires must be a date like 2027-01-31") from None


def parse_engagements(text: str, source: str = "engagements.toml") -> list[Engagement]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise AuthzError(f"{source}: invalid TOML: {e}", "fix the TOML syntax") from None
    out, seen = [], set()
    for i, raw in enumerate(data.get("engagement", [])):
        where = f"{source} engagement #{i + 1}"
        for key in ("id", "target", "methods", "expires"):
            if key not in raw:
                raise AuthzError(f"{where}: missing `{key}`")
        unknown = set(raw) - {"id", "target", "methods", "expires", "reference", "notes"}
        if unknown:
            raise AuthzError(f"{where}: unknown keys {', '.join(sorted(unknown))}")
        kind = str(raw["target"]).split(":", 1)[0]
        if kind not in TARGET_KINDS or ":" not in str(raw["target"]):
            raise AuthzError(f"{where}: target must start with one of "
                             f"{', '.join(k + ':' for k in TARGET_KINDS)}")
        methods = tuple(raw["methods"])
        bad = [m for m in methods if m not in METHODS]
        if bad or not methods:
            raise AuthzError(f"{where}: methods must be from {', '.join(METHODS)}")
        if raw["id"] in seen:
            raise AuthzError(f"{where}: duplicate id {raw['id']}")
        seen.add(raw["id"])
        out.append(Engagement(str(raw["id"]), normalize_target(str(raw["target"])),
                              methods, _date(raw["expires"], where),
                              str(raw.get("reference", "")), str(raw.get("notes", ""))))
    return out


def normalize_target(target: str) -> str:
    kind, _, rest = target.partition(":")
    if kind == "github":
        return f"github:{rest.strip().lower()}"
    if kind == "local":
        return f"local:{Path(rest).expanduser().resolve()}"
    return f"{kind}:{rest.strip()}"


def load_engagements(path: Path | None, log: auditlog.AuditLog | None = None
                     ) -> list[Engagement]:
    if path is None or not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    engagements = parse_engagements(text, path.name)
    if log is not None:
        record_changes(engagements, log)
    return engagements


def _summary(e: Engagement) -> dict:
    d = asdict(e)
    d["expires"] = e.expires.isoformat()
    d["methods"] = list(e.methods)
    return d


def record_changes(engagements: list[Engagement], log: auditlog.AuditLog) -> None:
    """Log added, removed and changed engagements since the last load, with
    old and new values (the file itself can be edited by hand)."""
    state_file = log.path.parent / "engagements-seen.json"
    now = {e.id: _summary(e) for e in engagements}
    digest = hashlib.sha256(json.dumps(now, sort_keys=True).encode()).hexdigest()
    try:
        before = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        before = {"digest": None, "engagements": {}}
    if before.get("digest") == digest:
        return
    old = before.get("engagements", {})
    changes = []
    for eid in sorted(set(old) | set(now)):
        if old.get(eid) != now.get(eid):
            changes.append({"id": eid, "old": old.get(eid), "new": now.get(eid)})
    log.write("engagements_changed", changes=changes)
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps({"digest": digest, "engagements": now}, indent=2),
                          encoding="utf-8")


# --- decisions -----------------------------------------------------------

def authorize(target: str, method: str, *, denylist: list[str] | None = None,
              engagements: list[Engagement] | None = None,
              public_scope_ok: bool | None = None, builtin_labs: set[str] | None = None,
              today: dt.date | None = None,
              log: auditlog.AuditLog | None = None) -> Decision:
    """Decide, record and return. Never raises; call `.require()` to enforce."""
    today = today or dt.date.today()
    target = normalize_target(target)
    kind, _, name = target.partition(":")
    d = Decision(False, target, method)

    if method not in METHODS:
        d.reasons.append(f"unknown method {method!r}")
    elif kind not in TARGET_KINDS or not name:
        d.reasons.append(f"unknown target {target!r}")
    elif kind == "github" and name in [x.lower() for x in (denylist or [])]:
        d.reasons.append("target is on your denylist")
    else:
        matching = [e for e in (engagements or []) if e.target == target]
        valid = [e for e in matching if method in e.methods and e.expires >= today]
        expired = [e for e in matching if method in e.methods and e.expires < today]

        if kind == "github":
            if method == "dynamic":
                d.reasons.append("dynamic testing of live or third-party systems is "
                                 "not supported; use a local lab")
            elif valid:
                d.allowed, d.basis, d.engagement = True, "engagement", valid[0].id
            elif public_scope_ok:
                d.allowed, d.basis = True, "public source with a published security policy"
            else:
                d.reasons.append("public-source scope check did not pass and no "
                                 "unexpired engagement allows it")
        elif kind == "local":
            if method in ("static", "dependency"):
                d.allowed, d.basis = True, "code already on your disk, read only"
            else:
                d.reasons.append("dynamic testing needs a running app in a lab "
                                 "(`lab:` or `image:` target)")
        elif kind == "lab":
            if method == "dynamic" and name in (builtin_labs or set()):
                d.allowed, d.basis = True, "built-in intentionally vulnerable lab"
            elif method == "dynamic":
                d.reasons.append(f"no built-in lab named {name!r}")
            else:
                d.reasons.append("labs are for dynamic testing only")
        elif kind == "image":
            if method != "dynamic":
                d.reasons.append("app images are for dynamic testing only")
            elif valid:
                d.allowed, d.basis, d.engagement = True, "engagement", valid[0].id
            else:
                d.reasons.append("no unexpired engagement allows dynamic testing of "
                                 "this image")
        if not d.allowed and expired:
            d.reasons.append(f"engagement {expired[0].id} expired on "
                             f"{expired[0].expires.isoformat()}")

    if log is not None:
        log.write("authorization", target=d.target, method=d.method,
                  allowed=d.allowed, basis=d.basis, reasons=d.reasons,
                  engagement=d.engagement)
    return d
