"""Persistent memory: assessments, issues, human verdicts, cache, checkpoints.

One SQLite file in the user's state folder. Every row is keyed by target
(`github:owner/repo` or `local:/path`), so what you learn about one project
never leaks into another.

What it enables:
- skipping a scan whose inputs haven't changed (cache key, see `cache_key`);
- carrying human verdicts forward by fingerprint, across commits;
- noticing issues that disappeared since the last run ("possibly fixed";
  only a person marks them remediated);
- resuming an interrupted or paused assessment from its checkpoints;
- per-assessment metrics for `jarvis history`.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path

from jarvis.findings import HUMAN_ONLY, Outcome

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY, target TEXT NOT NULL, kind TEXT NOT NULL,
    commit_id TEXT, cache_key TEXT, mode TEXT, state TEXT NOT NULL,
    started REAL NOT NULL, finished REAL, out_dir TEXT, args TEXT,
    metrics TEXT, environment TEXT, reused_from TEXT);
CREATE INDEX IF NOT EXISTS assessments_target ON assessments(target, started);
CREATE INDEX IF NOT EXISTS assessments_key ON assessments(cache_key, state);
CREATE TABLE IF NOT EXISTS issues (
    assessment_id TEXT NOT NULL, target TEXT NOT NULL, fingerprint TEXT NOT NULL,
    issue_id TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (assessment_id, fingerprint));
CREATE INDEX IF NOT EXISTS issues_target ON issues(target, fingerprint);
CREATE INDEX IF NOT EXISTS issues_id ON issues(issue_id);
CREATE TABLE IF NOT EXISTS verdicts (
    target TEXT NOT NULL, fingerprint TEXT NOT NULL, status TEXT NOT NULL,
    note TEXT, decided_at REAL NOT NULL, PRIMARY KEY (target, fingerprint));
CREATE TABLE IF NOT EXISTS verdict_history (
    target TEXT NOT NULL, fingerprint TEXT NOT NULL, status TEXT NOT NULL,
    note TEXT, decided_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS summaries (
    assessment_id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS checkpoints (
    assessment_id TEXT NOT NULL, step TEXT NOT NULL, status TEXT NOT NULL,
    data TEXT, at REAL NOT NULL, PRIMARY KEY (assessment_id, step));
CREATE TABLE IF NOT EXISTS cache (
    key TEXT PRIMARY KEY, target TEXT NOT NULL, value TEXT NOT NULL,
    created REAL NOT NULL);
"""


def cache_key(*, target: str, content: str, image_id: str | None, versions: dict,
              config_hash: str, mode: str, models: dict) -> str:
    """Everything that can change results: the code, the scanner image and
    rule versions, settings, mode, and Jarvis's own result models."""
    payload = json.dumps({"target": target, "content": content, "image": image_id,
                          "versions": versions, "config": config_hash, "mode": mode,
                          "models": models}, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def content_hash(root: Path, files) -> str:
    """Hash of the scanned files' paths and contents, so uncommitted edits
    in a local folder invalidate the cache just like a new commit."""
    h = hashlib.sha256()
    for path in sorted(files, key=lambda p: str(p.relative_to(root))):
        h.update(str(path.relative_to(root)).encode() + b"\0")
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 16), b""):
                    h.update(chunk)
        except OSError:
            h.update(b"<unreadable>")
        h.update(b"\0")
    return h.hexdigest()


class Memory:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        return db

    def _exec(self, sql: str, args=()) -> list[sqlite3.Row]:
        with closing(self._connect()) as db, db:
            return db.execute(sql, args).fetchall()

    # --- assessments ---

    def start(self, target: str, kind: str, *, mode: str = "standard",
              out_dir: Path | None = None, args: dict | None = None,
              cache_key: str | None = None, commit: str | None = None) -> str:
        aid = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        self._exec("INSERT INTO assessments (id, target, kind, commit_id, cache_key, "
                   "mode, state, started, out_dir, args) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (aid, target, kind, commit, cache_key, mode, "running", time.time(),
                    str(out_dir) if out_dir else None, json.dumps(args or {})))
        return aid

    def finish(self, aid: str, state: str, *, metrics: dict | None = None,
               environment: dict | None = None, summary: dict | None = None,
               issues: list[dict] | None = None, reused_from: str | None = None,
               cache_key: str | None = None) -> None:
        with closing(self._connect()) as db, db:
            row = db.execute("SELECT target FROM assessments WHERE id=?", (aid,)).fetchone()
            target = row["target"]
            db.execute("UPDATE assessments SET state=?, finished=?, metrics=?, "
                       "environment=?, reused_from=?, cache_key=COALESCE(?, cache_key) "
                       "WHERE id=?",
                       (state, time.time(), json.dumps(metrics or {}),
                        json.dumps(environment or {}), reused_from, cache_key, aid))
            if summary is not None:
                db.execute("INSERT OR REPLACE INTO summaries VALUES (?,?)",
                           (aid, json.dumps(summary)))
            for i in issues or []:
                db.execute("INSERT OR REPLACE INTO issues VALUES (?,?,?,?,?)",
                           (aid, target, i["fingerprint"], i["id"], json.dumps(i)))

    def get(self, aid: str) -> dict | None:
        rows = self._exec("SELECT * FROM assessments WHERE id=?", (aid,))
        return _row(rows[0]) if rows else None

    def history(self, target: str | None = None, limit: int = 50) -> list[dict]:
        if target:
            rows = self._exec("SELECT * FROM assessments WHERE target=? ORDER BY started "
                              "DESC LIMIT ?", (target, limit))
        else:
            rows = self._exec("SELECT * FROM assessments ORDER BY started DESC LIMIT ?",
                              (limit,))
        return [_row(r) for r in rows]

    def cached(self, key: str, max_age_seconds: float | None = None) -> dict | None:
        """Latest complete assessment with this cache key, and its summary."""
        rows = self._exec("SELECT a.*, s.data AS summary FROM assessments a JOIN "
                          "summaries s ON s.assessment_id = a.id WHERE a.cache_key=? "
                          "AND a.state='complete' ORDER BY a.finished DESC LIMIT 1", (key,))
        if not rows:
            return None
        r = _row(rows[0])
        if max_age_seconds is not None and time.time() - (r["finished"] or 0) > max_age_seconds:
            return None
        r["summary"] = json.loads(rows[0]["summary"])
        return r

    def previous_complete(self, target: str, before: str) -> dict | None:
        rows = self._exec("SELECT * FROM assessments WHERE target=? AND id<>? AND "
                          "state IN ('complete','incomplete') ORDER BY started DESC "
                          "LIMIT 1", (target, before))
        return _row(rows[0]) if rows else None

    def issues_of(self, aid: str) -> list[dict]:
        return [json.loads(r["data"]) for r in
                self._exec("SELECT data FROM issues WHERE assessment_id=?", (aid,))]

    def summary_of(self, aid: str) -> dict | None:
        rows = self._exec("SELECT data FROM summaries WHERE assessment_id=?", (aid,))
        return json.loads(rows[0]["data"]) if rows else None

    # --- verdicts ---

    def set_verdict(self, target: str, fingerprint: str, status: str,
                    note: str = "") -> None:
        Outcome(status)                       # validates
        now = time.time()
        self._exec("INSERT OR REPLACE INTO verdicts VALUES (?,?,?,?,?)",
                   (target, fingerprint, status, note, now))
        self._exec("INSERT INTO verdict_history VALUES (?,?,?,?,?)",
                   (target, fingerprint, status, note, now))

    def verdicts(self, target: str) -> dict[str, dict]:
        return {r["fingerprint"]: {"status": r["status"], "note": r["note"],
                                   "decided_at": r["decided_at"]}
                for r in self._exec("SELECT * FROM verdicts WHERE target=?", (target,))}

    def find_issue(self, issue_id: str, target: str | None = None) -> list[dict]:
        sql = ("SELECT i.target, i.fingerprint, i.data FROM issues i JOIN assessments a "
               "ON a.id = i.assessment_id WHERE i.issue_id=?")
        args: tuple = (issue_id,)
        if target:
            sql += " AND i.target=?"
            args += (target,)
        seen, out = set(), []
        for r in self._exec(sql + " ORDER BY a.started DESC", args):
            if (r["target"], r["fingerprint"]) not in seen:
                seen.add((r["target"], r["fingerprint"]))
                out.append({"target": r["target"], "fingerprint": r["fingerprint"],
                            "issue": json.loads(r["data"])})
        return out

    # --- checkpoints ---

    def checkpoint(self, aid: str, step: str, status: str, data: dict | None = None) -> None:
        self._exec("INSERT OR REPLACE INTO checkpoints VALUES (?,?,?,?,?)",
                   (aid, step, status, json.dumps(data or {}), time.time()))

    def checkpoints(self, aid: str) -> dict[str, dict]:
        return {r["step"]: {"status": r["status"], "data": json.loads(r["data"] or "{}")}
                for r in self._exec("SELECT * FROM checkpoints WHERE assessment_id=?", (aid,))}

    # --- generic cache (AI reviews in M4) ---

    def cache_get(self, key: str) -> dict | None:
        rows = self._exec("SELECT value FROM cache WHERE key=?", (key,))
        return json.loads(rows[0]["value"]) if rows else None

    def cache_put(self, key: str, target: str, value: dict) -> None:
        self._exec("INSERT OR REPLACE INTO cache VALUES (?,?,?,?)",
                   (key, target, json.dumps(value), time.time()))


def _row(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in ("metrics", "environment", "args"):
        if d.get(k):
            try:
                d[k] = json.loads(d[k])
            except (TypeError, json.JSONDecodeError):
                pass
    return d


def apply_verdicts(issues: list[dict], verdicts: dict[str, dict]) -> int:
    """Set each issue's outcome from a human verdict on its fingerprint.
    Returns how many were applied. Only human-only statuses come from here."""
    n = 0
    for i in issues:
        v = verdicts.get(i["fingerprint"])
        if v:
            i["outcome"] = v["status"]
            i["basis"] = "human" if Outcome(v["status"]) in HUMAN_ONLY else i.get("basis")
            i["human_note"] = v.get("note") or ""
            n += 1
    return n


def possibly_fixed(previous: list[dict], current: list[dict]) -> list[dict]:
    """Issues present last time and gone now. Only a person can confirm a fix
    (`jarvis triage ... --status remediated`)."""
    now = {i["fingerprint"] for i in current}
    return [{"id": i["id"], "fingerprint": i["fingerprint"], "title": i["title"],
             "path": i["path"], "start_line": i.get("start_line")}
            for i in previous if i["fingerprint"] not in now]
