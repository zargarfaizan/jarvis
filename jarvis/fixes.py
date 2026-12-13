"""Built-in fix suggestions. Offline, deterministic, never edits your code.

Three sources, all from data the scanners already produced:

- Dependencies: the smallest upgrade that fixes every known issue in a
  package, worked out from the fixed versions in the OSV records.
- Semgrep autofixes: rules that ship a replacement are turned into a
  unified diff (autofix.patch) you can review and `git apply`.
- Bandit: short guidance for the most common Python findings.

Anything else gets no built-in suggestion; `--ai-fix` can fill those in.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from pathlib import Path

from jarvis.scanners import Finding


# --- dependency upgrades -------------------------------------------------

def vkey(version: str) -> tuple:
    """Sort key that orders most real-world version strings correctly
    (1.2.10 > 1.2.9, 1.0.0 > 1.0.0rc1, 2.0 > 1.9.9). Not a full semver or
    PEP 440 parser, so suggestions say "or later" and should be checked."""
    v = version.strip().lstrip("vV")
    key = []
    for part in re.findall(r"\d+|[A-Za-z]+", v):
        key.append((3, int(part)) if part.isdigit() else (0, part.lower()))
    key.append((2,))  # a release sorts after its own pre-releases
    return tuple(key)


def major(version: str) -> str:
    m = re.match(r"\D*(\d+)", version or "")
    return m.group(1) if m else ""


def min_fixed(current: str, fixed: list[str]) -> str | None:
    """Smallest fixed version newer than `current`, or None."""
    newer = [f for f in fixed if vkey(f) > vkey(current)]
    return min(newer, key=vkey) if newer else None


@dataclass
class Upgrade:
    ecosystem: str
    name: str
    current: str
    target: str | None          # None: no fixed version is published
    lockfile: str
    fixed: int = 0              # issues the target fixes
    unfixed: list[str] = field(default_factory=list)  # ids with no fix yet

    @property
    def total(self) -> int:
        return self.fixed + len(self.unfixed)

    @property
    def major_bump(self) -> bool:
        return bool(self.target) and major(self.target) != major(self.current)

    def text(self) -> str:
        if not self.target:
            return (f"No fixed version of {self.name} is published yet; "
                    "consider replacing or isolating it.")
        s = f"Upgrade {self.name} {self.current} -> {self.target} or later"
        if self.unfixed:
            s += f" (fixes {self.fixed} of {self.total}; " \
                 f"{len(self.unfixed)} have no fix yet)"
        if self.major_bump:
            s += ". Major version change: test before releasing"
        return s + "."


def upgrades(findings: list[Finding]) -> list[Upgrade]:
    """One upgrade per (lockfile, package, version), covering all its issues."""
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        x = f.extra
        if f.tool != "osv-scanner" or not x.get("name"):
            continue
        groups.setdefault((f.path, x.get("ecosystem") or "", x["name"],
                           x.get("version") or ""), []).append(f)

    out = []
    for (lockfile, eco, name, current), items in groups.items():
        needed, unfixed = [], []
        for f in items:
            m = min_fixed(current, f.extra.get("fixed") or [])
            (needed.append(m) if m else unfixed.append(f.rule.split(" ")[0]))
        target = max(needed, key=vkey) if needed else None
        out.append(Upgrade(eco, name, current, target, lockfile,
                           fixed=len(needed), unfixed=unfixed))
    return sorted(out, key=lambda u: (-u.total, u.name.lower()))


# --- semgrep autofixes ---------------------------------------------------

@dataclass
class Patch:
    path: str
    diff: str
    findings: list[Finding]


def autofix_patches(root: Path, findings: list[Finding]) -> list[Patch]:
    """Apply semgrep's replacements in memory and diff against the file.

    Offsets are byte offsets into the file the scanner saw, so this should
    run right after the scan. As a guard, a fix is skipped when its offset
    no longer falls on the reported line (lines moved since the scan) or
    when it overlaps another fix. Same-line edits can't be detected, which
    is one more reason to review the patch before applying it.
    """
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        x = f.extra
        if f.tool == "semgrep" and "autofix" in x and \
                isinstance(x.get("start_offset"), int) and \
                isinstance(x.get("end_offset"), int):
            by_file.setdefault(f.path, []).append(f)

    patches = []
    root = root.resolve()
    for rel, items in sorted(by_file.items()):
        path = (root / rel).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            continue
        original = path.read_bytes()
        data = bytearray(original)
        used: list[Finding] = []
        last_start = len(original) + 1
        for f in sorted(items, key=lambda f: f.extra["start_offset"],
                        reverse=True):
            a, b = f.extra["start_offset"], f.extra["end_offset"]
            if not (0 <= a <= b <= len(original)) or b > last_start:
                continue  # out of range, or overlaps a later fix
            if f.line and original[:a].count(b"\n") + 1 != f.line:
                continue  # file changed since the scan
            data[a:b] = f.extra["autofix"].encode("utf-8")
            last_start = a
            used.append(f)
        if not used:
            continue
        try:
            before = original.decode("utf-8").splitlines(keepends=True)
            after = bytes(data).decode("utf-8").splitlines(keepends=True)
        except UnicodeDecodeError:
            continue
        diff = "".join(difflib.unified_diff(before, after, f"a/{rel}",
                                            f"b/{rel}"))
        if diff:
            patches.append(Patch(rel, diff, sorted(used, key=lambda f: f.line or 0)))
    return patches


# --- bandit guidance -----------------------------------------------------

BANDIT_ADVICE = {
    "B102": "Avoid exec(); dispatch to known functions instead of running strings.",
    "B104": "Bind to 127.0.0.1 or a configured interface instead of 0.0.0.0.",
    "B105": "Move the secret to an environment variable or secret store, and rotate it.",
    "B106": "Move the secret to an environment variable or secret store, and rotate it.",
    "B107": "Move the secret to an environment variable or secret store, and rotate it.",
    "B108": "Use tempfile.mkstemp() or TemporaryDirectory() instead of a fixed /tmp path.",
    "B113": "Pass timeout= to the request so a slow server can't hang the process.",
    "B301": "Don't unpickle untrusted data; use JSON or a schema-validated format.",
    "B303": "Use hashlib.sha256 (or usedforsecurity=False if this isn't security).",
    "B324": "Use hashlib.sha256 (or usedforsecurity=False if this isn't security).",
    "B306": "Use tempfile.mkstemp() or NamedTemporaryFile() instead of mktemp().",
    "B307": "Use ast.literal_eval() for data, or avoid eval() entirely.",
    "B310": "Check the URL scheme is http(s) before opening it.",
    "B311": "Use the secrets module for tokens, passwords and anything security-related.",
    "B314": "Parse XML with defusedxml to block entity-expansion attacks.",
    "B320": "Parse XML with defusedxml to block entity-expansion attacks.",
    "B405": "Parse XML with defusedxml to block entity-expansion attacks.",
    "B410": "Parse XML with defusedxml to block entity-expansion attacks.",
    "B501": "Remove verify=False so TLS certificates are checked.",
    "B502": "Use ssl.PROTOCOL_TLS_CLIENT with a modern minimum version.",
    "B506": "Use yaml.safe_load() instead of yaml.load().",
    "B602": "Pass a list of arguments with shell=False; never build a shell string from input.",
    "B603": "Make sure every argument is trusted or validated; keep shell=False.",
    "B604": "Pass a list of arguments with shell=False; never build a shell string from input.",
    "B605": "Use subprocess.run([...]) with a list instead of os.system or a shell string.",
    "B607": "Call the program by its full path so PATH can't redirect it.",
    "B608": "Use parameterized queries (placeholders) instead of building SQL with strings.",
    "B610": "Avoid .extra(); use the ORM's query API or parameterized raw SQL.",
    "B611": "Pass parameters separately to RawSQL instead of formatting them in.",
    "B701": "Create the Jinja2 Environment with autoescape=True (or select_autoescape()).",
}


# --- tying it together ---------------------------------------------------

def annotate(findings: list[Finding], ups: list[Upgrade],
             patches: list[Patch]) -> None:
    """Set Finding.fix in place from the suggestions above."""
    up_by_key = {(u.lockfile, u.name, u.current): u for u in ups}
    patched = {id(f) for p in patches for f in p.findings}
    for f in findings:
        x = f.extra
        if f.tool == "osv-scanner":
            u = up_by_key.get((f.path, x.get("name"), x.get("version")))
            if u:
                f.fix = u.text()
        elif id(f) in patched:
            f.fix = "Semgrep autofix available in autofix.patch; review, then `git apply`."
        elif f.tool == "bandit" and x.get("test_id") in BANDIT_ADVICE:
            f.fix = BANDIT_ADVICE[x["test_id"]]


@dataclass
class Suggestions:
    upgrades: list[Upgrade]
    patches: list[Patch]


def suggest(root: Path, findings: list[Finding]) -> Suggestions:
    ups = upgrades(findings)
    patches = autofix_patches(root, findings)
    annotate(findings, ups, patches)
    return Suggestions(ups, patches)


def write_patch(path: Path, patches) -> None:
    """Concatenate diffs into one file `git apply` accepts."""
    path.write_text("".join(p.diff if p.diff.endswith("\n") else p.diff + "\n"
                            for p in patches), encoding="utf-8")
