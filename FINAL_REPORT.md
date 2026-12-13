# Jarvis 2.0: final report (M1 to M7)

Date: 2026-12-13. Every number below comes from a GitHub Actions run on a
standard Ubuntu runner (4 CPUs, Docker), recorded in `bench/history/` and
the progress log in `DEVELOPMENT_PLAN.md`. Nothing was tuned on the
holdout set. Anything not measured is listed as not measured.

## What was built

| Milestone | PR | What it adds |
|:--|:--|:--|
| M1 Benchmark and findings | #4, #5, #6 | Labeled fixture corpus, `jarvis bench` (TP/FP/FN/TN, accuracy separate from noise, per language and category, history, regression gate), merged issues with evidence, CWE families, redaction, `jarvis doctor` |
| M2 Security and isolation | #7 | Fail-closed authorization (`engagements.toml`, denylist, expiry), append-only audit log, hardened git (no hooks, filters or config from scanned repos), lockfile-only dependency audit with an offline cached database, emergency stop |
| M3 Memory and performance | #8 | SQLite memory: result cache, verdicts carried across runs, "possibly fixed", checkpoints and `jarvis resume`, quick/standard/comprehensive modes, per-assessment metrics |
| M4 Context and AI review | #9 | App profile and context bundles (no AI); opt-in analyst + independent challenger review with a fixed outcome rule and verified citations; your own Claude Code subscription, local model, manual review packs, paid API off by default; pause on usage limit and resume |
| M5 Reports | #10 | `report.json` as the single source; `report.md`, per-issue pages, CSV; verified vs unverified sections; fix and regression test per issue |
| M6 Coverage and performance | #11 | Secret scanning (gitleaks, pinned), parallel scanners, `--changed-since auto` for CI, process-memory measurement |
| M7 Local lab | #12 | `jarvis lab run`: passive ZAP baseline against a built-in lab or your own image, on an internal network with no internet, always cleaned up |

312 unit, integration and regression tests pass on Python 3.11, 3.12 and
3.13. Each PR also ran the real scanner image end to end in CI.

## Benchmark results (live, CI)

**Labeled fixtures** (Python and JavaScript/TypeScript apps, 65 cases after M6):

| Run | Precision | Recall | Notes |
|:--|--:|--:|:--|
| M1 baseline (61 cases) | 81.6% | 86.1% | TP 31, FP 7, FN 5 |
| M6, standard mode (65 cases) | 82.5% | 86.8% | TP 33, FP 7, FN 5, TN 20; both new secrets found, both look-alikes passed |
| M6, quick mode | 90.9% | 52.6% | Faster, misses about half; for PR feedback only |
| Cached rerun (unchanged code) | same | same | 0.69 s instead of about 45 s |

Merging cut 100 raw scanner items to 48 issues (duplicate rate 60% → 14%)
with detection unchanged.

**OWASP BenchmarkPython** (external, GPL-3.0, downloaded at run time):

| Set | Cases | Precision | Recall | False-positive rate |
|:--|--:|--:|--:|--:|
| Dev | 988 (366 vulnerable) | 54.9% | 57.1% | 27.7% |
| Holdout (never inspected while tuning) | 242 (86 vulnerable) | 59.6% | 65.1% | 24.4% |

**Local lab** (`flask-lab`, 9 cases, passive ZAP): precision 100%, recall
80% (TP 4, FP 0, FN 1, TN 4). The miss is a reflected XSS, which a passive
scan is not designed to find.

**Performance:** about 45 s cold for both fixture apps; parallel scanners
25.1 s vs 28.2 s one at a time on the Python app (same issues).
osv-scanner uses about 2.8 GB of process memory while downloading the npm
vulnerability database (semgrep about 0.3 GB), within the 4 GB container
limit. An earlier guess that this was page cache was wrong and has been
corrected.

**Still missed on fixtures:** NoSQL injection, JWT decode without verify,
weak random and prototype pollution (TypeScript/JavaScript), and one Python
path traversal. **Still flagged though safe:** allowlisted SQL, list-form
and constant commands, safe template variables, allowlisted SSRF, escaped
XSS, escaped regex.

## Security properties verified in CI

- Unauthorized targets refused before any container starts (image, lab).
- Dependency audits see only lockfiles; later runs use the cached database
  with no network; containers that read source code have no network.
- Hostile repository tests: git hooks, filters, attributes and tool
  configs never execute; `git apply --check` runs on copies.
- Ctrl-C kills only this run's containers; resume reuses finished
  scanners (tested on a real interrupt).
- Secret values never appear in reports, the audit log or memory.
- Lab network has no internet access; every ZAP alert was for the lab
  host and a GET request; no containers or networks are left behind.

## Not verified, or not done

- **AI review accuracy with a real model was not measured.** CI has no
  Claude account by design, and I didn't use this workspace's account.
  The provider safeguards (no API-key or cloud billing, no tools, empty
  folder, usage-limit pause) are tested against a fake `claude` CLI. To
  measure it with your own quota:
  `jarvis bench run --layers issues,reviewed --review-provider claude_code`.
- Not done, each with a recorded reason: incremental Semgrep (D21),
  CodeQL (D22: license and size), variant hunting (D23), active scanning
  and Schemathesis (D25), Juice Shop and other large labs (D26), packet
  capture of lab traffic (D27: isolation is checked by an in-network probe
  and by host checks on every alert).
- `jarvis scan` of a GitHub repository was not exercised in CI, which only
  uses the local fixtures as instructed. Clone reuse is unit-tested only.
- Podman and macOS/Windows hosts were not tested; CI uses Docker on Linux.
- A repository's own `.semgrepignore` and `.gitleaksignore` are honored
  (they are the authors' decisions) and listed in each report.

## Installation

Needs Python 3.11 or later, Git, and Docker or Podman.

```bash
git clone https://github.com/zargarfaizan/jarvis && cd jarvis
pip install -e .
jarvis setup          # builds the scanner image (needs internet once)
jarvis doctor         # checks the runtime, image, and Claude setup if any

jarvis audit .                                   # your own code, no AI
jarvis audit . --changed-since auto --fail-on high --sarif jarvis.sarif   # in CI
jarvis lab run flask-lab                         # passive dynamic test of the lab
```

Optional AI review with your own Claude subscription: install Claude Code,
sign in with `claude auth login` (a Claude.ai account, not an API key),
then `jarvis audit . --review`. Jarvis never reads or stores credentials,
and works fully without Claude.
