# Jarvis

Scope-checked, sandboxed vulnerability research for public open-source
projects, built for coordinated disclosure.

Jarvis finds projects that regularly publish security advisories, checks
that a project is in scope before touching it, and runs static analysis
and dependency audits inside a locked-down container. Each target gets a
`notes.md` with the findings, the project's security policy, and where to
report.

> Jarvis finds leads, not vulnerabilities. Every finding needs a human to
> confirm it is real, reachable and not already reported before anything
> is sent to a maintainer.

## What makes it different

**Scope is enforced in code, not left to good intentions.** `jarvis scan`
refuses a repository unless it is:

- public, not archived, not disabled and not a fork (scan the upstream);
- not on your denylist;
- covered by a security policy (`SECURITY.md` in the repo, in `.github/`
  or `docs/`, or the org-wide policy in `<owner>/.github`).

The result, including the reporting channel (GitHub private vulnerability
reporting when enabled, otherwise the policy), is saved to `scope.json`
before any code is cloned.

**Authorization is one decision point, checked before every action.**
`jarvis/authz.py` decides, for each target and method (`static`,
`dependency`, `dynamic`), and the container layer refuses to start
anything without an allow decision. Every decision, every container
command and every change to your engagements (old and new values) goes to
an append-only audit log in your own folder. Nothing is decided by AI.

| Target | static, dependency | dynamic |
|:--|:--|:--|
| Public GitHub repo (`scan`) | if it passes the scope check above, or an unexpired engagement allows it | never: no testing of live systems |
| Local folder (`audit`) | yes: reading code already on your disk | no |
| Built-in lab | no | yes: an intentionally vulnerable app on an isolated network |
| Your app image | no | only with an unexpired engagement |

Engagements are written in `~/.config/jarvis/engagements.toml` (created by
`jarvis init`, listed by `jarvis engagements`). Expired or unknown means
refused.

**Scanners never run on your machine.** Every scanner runs in a Docker or
Podman container with:

| Protection | Setting |
|:--|:--|
| Network | none for static analysis |
| Source code | mounted read-only |
| Container filesystem | read-only, with a small `/tmp` |
| Linux capabilities | all dropped, no privilege escalation |
| Resources | memory, CPU and process limits |
| User | your own UID, never root |

If no container runtime is available, Jarvis stops. There is no "run on
the host" fallback.

The dependency audit (osv-scanner) is the only scanner that ever has
network, and it **never sees your source**: Jarvis copies just the
lockfiles into a separate folder for it. It downloads OSV's vulnerability
database rather than querying the API, so your package list isn't sent
anywhere, and reuses the database with no network at all for 24 hours.
It never installs packages or runs project code. (Separately, the opt-in
`--ai-fix` sends short code excerpts to Claude; see
[Fix suggestions](#fix-suggestions).)

**Git can't run programs from a scanned repo.** A repository's own git
config and `.gitattributes` can make ordinary git commands run code
(fsmonitor, filters, external diff, hooks). Jarvis turns all of that off,
compares commits rather than working files, and checks patches on copies
in an empty folder. A test runs every git operation against a
booby-trapped repo and fails if anything executes.

**Emergency stop.** Ctrl-C, or a file named `STOP` in the work folder,
kills this run's containers (by label) and saves partial results, marked
interrupted.

**Cloning is hardened too:** shallow, single branch, no submodules, Git
hooks and LFS downloads turned off.

**Less noise.** Only security rules are used, and tests, examples, docs
and vendored code are skipped. On Flask, this cut 1,111 raw findings to 11.

## Language coverage

| Language | Static analysis | Dependencies |
|:--|:--|:--|
| Python | semgrep, bandit | osv-scanner |
| JavaScript / TypeScript | semgrep | osv-scanner |
| Go | semgrep | osv-scanner |
| Rust | semgrep | osv-scanner |
| Java / Kotlin | semgrep | osv-scanner |
| Ruby, PHP, C# | semgrep | osv-scanner |
| C / C++ | semgrep, flawfinder | |

Semgrep uses the community rules baked into the image at build time, so it
never downloads rules or sends metrics during a scan.

**Secrets**, in every language: gitleaks, offline, with its pinned default
rules. It runs with `--redact`, and Jarvis drops the secret value before
storing anything, so no report, log or cache holds it. Jarvis uses its own
gitleaks config, so a scanned repository's `.gitleaks.toml` can't switch
rules off. A repository's `.gitleaksignore` or `.semgrepignore` is honored
(they are the authors' recorded decisions), and the report says so.

Scanners run two at a time by default (`[sandbox] parallel`), each within
the memory and CPU limits; results are the same either way.

Images built before secret scanning was added still work: gitleaks is
listed as skipped with a hint to run `jarvis setup`.

### In CI

```bash
jarvis audit . --changed-since auto --fail-on high --sarif jarvis.sarif
```

`auto` uses the pull request's base branch from GitHub Actions, GitLab,
Bitbucket or Azure Pipelines, else `origin/main` or `origin/master`, else the
whole tree. Check out with full history (`fetch-depth: 0`). Exit codes: 0
passed, 4 blocking findings, 2 error (including a stopped run), 130 Ctrl-C.

## Install

Requires Python 3.11+, Git, and Docker or Podman.

```bash
git clone <this repo> && cd jarvis
pip install -e .
jarvis init             # your config folder, engagements file, health check
jarvis setup            # builds the jarvis-scanner image (one time)
```

Set a GitHub token to raise the API limit from 60 to 5,000 requests an
hour. A fine-grained token with no extra permissions is enough.

```bash
export GITHUB_TOKEN=github_pat_...   # or: gh auth login
```

## Usage

For a full walkthrough with example output and a worked triage example,
see **[GUIDE.md](GUIDE.md)**.

```bash
# 1. Find projects with frequent advisories in the past year
jarvis discover --days 365 --min 3 -o targets.csv

# 2. Check scope (several at once is fine)
jarvis check pallets/flask owner/other-repo

# 3. Scan one in-scope project
jarvis scan pallets/flask
#   -> work/pallets__flask/notes.md

# 4. When you're done, delete the clone and raw output (notes are kept)
jarvis clean pallets/flask
```

Exit codes: `0` success, `2` error, `3` out of scope, `4` audit gate failed.

## Auditing your own code (CI gate)

`jarvis audit` runs the same sandboxed scanners over a local checkout of
**code you own**, so you can test every change before it merges. It skips
the GitHub scope check (there is no third party to disclose to) and never
clones or fetches anything. Everything else is unchanged: the container,
the read-only mount, and network access for the dependency audit only.

```bash
# Scan the current folder; fail if anything HIGH or worse is found
jarvis audit .

# In a pull request: scan the whole tree, but only report findings in
# files this branch changed, and write SARIF for GitHub code scanning
jarvis audit . --changed-since origin/main --fail-on high --sarif jarvis.sarif
#   -> .jarvis/report.md
```

| Option | Meaning |
|:--|:--|
| `--changed-since REF` | Report only files changed since the merge base with `REF`. A dependency finding counts when its lockfile changed. |
| `--fail-on LEVEL` | `critical`, `high` (default), `medium`, `low` or `none` (report only). |
| `--sarif FILE` | Also write findings as SARIF 2.1.0. |
| `-o DIR` | Where raw output and `report.md` go (default `.jarvis/`, skipped by the scanners). |
| `--strict` | Exit `2` if any scanner fails or times out, instead of only warning. |
| `--ai-fix` | Ask Claude for fix suggestions. Opt-in; see [Fix suggestions](#fix-suggestions). |

A ready-to-copy GitHub Actions workflow is in
[docs/ci/jarvis-audit.yml](docs/ci/jarvis-audit.yml). It fails pull
requests on new HIGH findings and uploads everything to the repository's
Security tab.

To accept a false positive, suppress it in the code with a reason
(`# nosemgrep: rule-id`, `# nosec B602`) so the decision is reviewed with
the change. Scanners catch known patterns and vulnerable dependencies;
they do not find logic bugs such as broken authorization, so keep code
review in the loop.

## Fix suggestions

Every `audit` and `scan` now suggests fixes where it can. Nothing is ever
applied for you: suggestions go in the report, and code changes come as
patch files you review and apply yourself.

**Built in (always on, offline):**

- **Dependency upgrades.** For each vulnerable package, the smallest
  version that fixes all of its known issues, from the fixed versions in
  the OSV data. Major version jumps are flagged so you test before release.
- **Semgrep autofixes.** Rules that ship a replacement are turned into
  `autofix.patch`. Review it, then `git apply .jarvis/autofix.patch`.
- **Python guidance.** A one-line fix for the most common Bandit findings
  (shell injection, SQL built from strings, `yaml.load`, weak hashes, ...).

**AI (opt-in, `audit` only):**

```bash
export ANTHROPIC_API_KEY=...
jarvis audit . --ai-fix            # worst 10 findings by default
jarvis audit . --ai-fix --ai-max 3
```

For code findings without a built-in fix, Jarvis sends a short excerpt
(30 lines either side, by default) to Claude and asks whether the finding
is real and for the smallest safe patch. This is the only feature that
sends your code off the machine, so:

- it only runs when you pass `--ai-fix`, and lists the files first;
- findings that may involve a secret (passwords, keys, tokens) are never
  sent, because the excerpt would contain the secret itself;
- dependency findings are never sent; the upgrade advice covers them;
- each returned patch is checked with `git apply --check`. Clean ones go
  in `ai-fix.patch`, the rest are shown in the report for a manual edit.

Treat AI patches like a code review comment from someone who has only
seen a few dozen lines: usually right about the risk, sometimes wrong
about the fix. Settings are in the `[ai]` section of `jarvis.example.toml`.

## Memory, modes and triage

Jarvis remembers past assessments in a small database in your own folder
(`~/.local/state/jarvis/memory.sqlite3`), kept separate per target.

- **Nothing changed, nothing rescanned.** If the code, scanner versions,
  rules, settings and mode are all the same as a recent complete run, its
  results are reused and no containers start (`--no-cache` to force a
  rescan). Cached results expire with the vulnerability database (24 h).
- **Your verdicts stick.** `jarvis triage J1a2b3c4d5e --status
  confirmed_false_positive --note "column is allowlisted"` records a
  decision on an issue; it is applied to every later assessment of that
  target by the issue's fingerprint, which survives edits elsewhere in the
  file. Issues are never hidden: a confirmed false positive is still listed,
  labeled as such.
- **Possibly fixed.** Issues that were present last time and are gone now
  are listed separately. Only you mark them remediated.
- **Resume.** Ctrl-C or a failure partway through leaves a checkpoint;
  `jarvis resume <id>` reruns only the scanners that didn't finish.
  `jarvis history` lists assessments with time, cache use and issue counts.
- **Modes.** `--mode quick` (high- and medium-confidence rules, for pull
  requests), `standard` (default, every scanner) or `comprehensive`.
- **Live progress** shows the running scanner and elapsed time.

## Local lab (dynamic, passive)

```bash
jarvis lab list
jarvis lab run flask-lab                      # built-in app with labeled weaknesses
jarvis lab run --image my/app:dev --port 3000 # your own image; needs an engagement
```

Jarvis builds or uses the app image, runs it on an internal container
network with no internet access (checked before scanning; the scan is
refused otherwise), runs a passive OWASP ZAP baseline against
`http://target:<port>/` only, and removes every container and the network
afterwards, also after errors or Ctrl-C. The spider doesn't submit forms
and no active attack is made, so only GET requests are sent. Results go to
`lab-results/lab-report.md` and `lab-results.json`; for the built-in lab
they are scored against its labels. Testing anything other than a lab or
your own image is not supported. Needs a clone with `pip install -e .`
(the labs live in `labs/`), and the first run downloads the ZAP image
(about 1.5 GB) and builds the lab.

## Reports

Every `audit` and `scan` writes the same set, all from one source:

| File | What it is |
|:--|:--|
| `report.json` | Everything, machine-readable (schema version 1) |
| `report.md` | Summary, scope and method, app profile, coverage, then issues grouped by how far they are verified, limitations, time and AI usage |
| `findings/<id>.md` | One page per issue, ready to paste into a ticket |
| `findings.csv` | One row per issue (safe to open in a spreadsheet) |
| `--sarif FILE` | GitHub code scanning; one result per scanner observation, tagged with its issue |

Issues are grouped as: **confirmed by a person**, **unverified scanner
observations**, **AI-labeled (unverified)**, **false positives confirmed
by a person** (still listed), and **possibly fixed**. Each issue says what
is wrong, why it matters, where (linked to the commit for `scan`), what
the scanners saw and how strong that evidence is, how to fix it, and a
regression test to add. Raw scanner observations follow as an appendix;
the `--fail-on` gate still counts those, exactly as before.

## Independent AI review (optional)

Off unless you ask. With `--review`, each important code finding goes
through two separate passes: an **analyst** decides whether it is really
exploitable here, then an independent **challenger** argues against that
answer (it sees the verdict and reasons, not the confidence). The outcome
comes from a fixed rule, not from the model:

| Analyst | Challenger | Outcome |
|:--|:--|:--|
| vulnerable | agrees | suspected vulnerability |
| not vulnerable | agrees | suspected false positive |
| anything | disagrees or lacks information | needs review |

- Every claim must quote a line Jarvis actually showed the model; any
  claim it can't find there makes the finding "needs review".
- Nothing is hidden or confirmed by AI. Suspected false positives stay in
  the report and still count for `--fail-on`; only you confirm
  (`jarvis triage`).
- The model sees a context bundle (the function, imports, callers, nearby
  checks, and a profile of the app), with secrets redacted, marked as
  untrusted data. It gets no tools, no project settings, no MCP servers.

```bash
jarvis audit . --review                    # your own Claude Code subscription
jarvis audit . --provider local            # a model on this machine (Ollama, LM Studio)
jarvis audit . --provider manual           # writes review packs; no model is called
```

**Your account, never anyone else's.** `claude_code` runs the `claude` CLI
you installed and signed in to yourself (`claude auth login`). Jarvis never
reads, stores or copies credentials. It refuses to send anything if Claude
Code is signed in with an API key or a cloud provider, strips
`ANTHROPIC_API_KEY` and similar variables from the call, and stops if a
session reports an API key source. A paid API provider exists but is off
unless you set `allow_paid_api = true` under `[review]`.

**Limits.** Reviews are cached by finding, code and prompt version, so an
unchanged rerun makes no calls. A per-run budget (findings and characters)
is checked before each call. If you hit your usage limit, finished reviews
are kept, the assessment is marked paused, and `jarvis resume <id>` carries
on later. Without Claude, everything else works and the report says the
review was skipped.

**Manual review packs.** `--provider manual` writes one pack per finding
to `review-packs/`. Review them in your own Claude Code session with the
skill in `integrations/claude-code/jarvis-review/`, then run `jarvis review
import <folder>` and the same audit again with `--provider manual`.

Accuracy of AI review with a real model has not been measured in this
repository's CI (it has no Claude account by design). Measure it on your
machine with `jarvis bench run --layers issues,reviewed --review-provider
claude_code`, which uses your own quota.

## Health check

```bash
jarvis doctor
```

Checks Python, Git, Docker or Podman, the scanner image and its versions,
your work folder, GitHub token, and (optionally) Claude Code. Each problem
comes with a fix. Claude Code is optional: without it, AI review is
skipped and everything else works.

## Measuring accuracy

`jarvis bench` scores Jarvis against small labeled apps with known
vulnerabilities and safe look-alikes, and against the independent OWASP
BenchmarkPython suite (downloaded at run time, split into dev and holdout
sets). It reports precision, recall, false positives, false negatives,
scan time and memory, per language and category, keeps every run in
`bench/history/`, and fails on a recall drop. See
[bench/README.md](bench/README.md).

```bash
jarvis bench run --name baseline
```

## Configuration

Optional. Copy `jarvis.example.toml` to `jarvis.toml`. The defaults are
the strict ones, so any loosening is written down where you can see it.

## Rules of engagement

- Scan only public open-source code, within the project's published scope.
- Use `jarvis audit` only on code you own or are authorized to test.
- Review every suggested fix before applying it. Jarvis never applies one.
- Never test against systems you don't own. Reproduce bugs in a
  disposable container or VM.
- Check the project's past advisories, NVD and changelog before reporting.
- Report through the project's documented channel. No public 0-days.
- Scanner output is never a report by itself.

## Roadmap

- Automatic dedup against past advisories
- Variant hunting: turn past fix commits into semgrep rules
- Report tracking with follow-up reminders and advisory drafts
- CodeQL support

## License

MIT. The bundled semgrep community rules are under the
[Semgrep Rules License](https://semgrep.dev/legal/rules-license), which
allows this kind of use but not reselling them as a service.
