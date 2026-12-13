"""Independent, established benchmarks, fetched at run time.

Each benchmark is downloaded (never vendored: several are GPL), pinned to
a commit for reproducibility, and converted to Jarvis's ground-truth
format. Cases are split into a **dev** set and a **holdout** set by a hash
of the case name, so the split is fixed, can't be hand-picked, and is the
same on every machine.

Rules (see DEVELOPMENT_PLAN.md section 6a): tune only on dev; holdout is
scored at milestone ends and reported as is.
"""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from jarvis import paths, safegit
from jarvis.errors import JarvisError

HOLDOUT_EVERY = 5      # about 1 case in 5 goes to holdout


@dataclass(frozen=True)
class Benchmark:
    name: str
    repo: str
    commit: str
    expected_file: str
    license: str
    homepage: str


BENCHMARKS = {
    "benchmarkpython": Benchmark(
        "benchmarkpython", "OWASP-Benchmark/BenchmarkPython",
        "f1291485808b66e20ddb6b01b10dc71b3df8c8ba", "expectedresults-0.1.csv",
        "GPL-3.0", "https://github.com/OWASP-Benchmark/BenchmarkPython"),
}


def in_holdout(case_name: str) -> bool:
    return int(hashlib.sha256(case_name.encode()).hexdigest(), 16) % HOLDOUT_EVERY == 0


def fetch(name: str, root: Path | None = None) -> Path:
    """Clone the benchmark at its pinned commit (once; reused after)."""
    b = BENCHMARKS.get(name)
    if b is None:
        raise JarvisError(f"unknown benchmark {name!r}",
                          "available: " + ", ".join(BENCHMARKS))
    dest = (root or paths.cache_dir() / "benchmarks") / b.name
    if dest.exists() and safegit.head_commit(dest) == b.commit:
        return dest
    if dest.exists():
        import shutil
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    p = safegit.clone(f"https://github.com/{b.repo}.git", dest)
    if p.returncode != 0:
        raise JarvisError(f"could not download {b.name}: {p.stderr.strip()}",
                          "check your network")
    if safegit.head_commit(dest) != b.commit:
        for args in (["fetch", "--depth", "1", "origin", b.commit],
                     ["checkout", "--quiet", "--detach", b.commit]):
            p = safegit.run(args, cwd=dest, network=True, timeout=600)
            if p.returncode != 0:
                raise JarvisError(f"could not check out {b.name} at {b.commit[:12]}: "
                                  f"{p.stderr.strip()}")
    return dest


def convert(name: str, src: Path) -> dict[str, dict]:
    """Ground truth for the dev and holdout sets, in bench's format."""
    b = BENCHMARKS[name]
    cases = {"dev": [], "holdout": []}
    with open(src / b.expected_file, newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            test, category, real, cwe_id = (c.strip() for c in row[:4])
            path = f"testcode/{test}.py"
            file = src / path
            if not file.exists():
                continue
            n = max(1, len(file.read_text(encoding="utf-8", errors="replace").splitlines()))
            case = {"id": test, "kind": "code", "path": path, "lines": [[1, n]],
                    "cwe": f"CWE-{int(cwe_id)}", "vulnerable": real.lower() == "true",
                    "note": f"{b.name} category {category}"}
            cases["holdout" if in_holdout(test) else "dev"].append(case)
    out = {}
    for dataset, items in cases.items():
        out[dataset] = {"version": 1, "source": b.homepage, "commit": b.commit,
                        "license": b.license, "dataset": dataset,
                        "description": f"{b.name} {dataset} set (hash split, 1 in "
                                       f"{HOLDOUT_EVERY} to holdout)",
                        "cases": items}
    return out


def prepare(name: str, out_dir: Path, root: Path | None = None) -> tuple[Path, dict]:
    """Fetch, convert and write expected-dev.json and expected-holdout.json."""
    src = fetch(name, root)
    sets = convert(name, src)
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {}
    for dataset, data in sets.items():
        f = out_dir / f"expected-{dataset}.json"
        f.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
        files[dataset] = f
    return src, files
