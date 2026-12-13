# Jarvis 2.0 development plan

Status: **Milestone 0 (review and plan) done. Nothing below is implemented yet
unless it is ticked.** Each milestone ships as its own pull request with tests,
docs and, where it claims an improvement, a measurement.

## 1. Goals and constraints

Agreed with the owner on 2026-12-12:

| Topic | Decision |
|:--|:--|
| Main user | The owner, finding vulnerabilities in open-source projects where testing is authorized. `scan` is the priority; `audit` (own code) must keep working. |
| Success measure | Accuracy, not volume: fewer false positives, nothing silently dropped, every claim backed by evidence. |
| Dependencies | Allowed when they clearly earn their place. Keep it lightweight. Anthropic SDK optional. |
| Where it runs | The owner's machine, with Docker or Podman. This plan is developed in a workspace **without Docker**, so scanner and benchmark runs are done by the owner (commands in section 9). |
| AI budget | **$0 extra.** Default AI path is the owner's Claude subscription through Claude Code. A paid API key is never required; the existing `--ai-fix` API path stays optional and off by default. Automated tests use mocked AI responses. |
| Style | Modular but not overengineered. Adapt the current flat package; no big-bang rewrite. |

## 2. What exists today (v0.1 + `audit` + fix suggestions)

About 1,800 lines of Python, 54 passing tests, no runtime dependencies.

| Module | Role | Verdict |
|:--|:--|:--|
| `github.py` | Read-only REST client, stdlib only | Keep |
| `discover.py` | Ranks repos by advisories published | Keep; feeds variant hunting later |
| `scope.py` | Public, active, not a fork, has a security policy | Keep as the *public-source* check; extend into authorization (M2) |
| `workspace.py` | Hardened shallow clone | Keep; add reuse of existing clones (M3) |
| `sandbox.py` | Read-only, no-network, non-root containers | Keep; tighten the dependency audit's network (M2) |
| `scanners.py` | 4 scanners, detection, parsing, ranking | Split: definitions stay, parsing moves to normalization (M1) |
| `pipeline.py` | `scan` flow, notes.md | Becomes the orchestrator (M3) |
| `audit.py` | Own-code mode, gate, report, SARIF | Keep; reporting moves to a shared renderer (M5) |
| `fixes.py` | Upgrade advice, semgrep autofix, Bandit advice | Keep |
| `ai.py` | Opt-in paid API fixes | Becomes one optional provider (M4) |

What works well and must not regress: the container hardening, the hardened
clone, fail-closed scope refusal, read-only source, no host fallback, the
`audit` gate and SARIF, and fix suggestions that never edit code.

## 3. Review findings, by priority

Ranked by how much each one hurts accuracy or safety today.

1. **Scanner confidence and CWE are thrown away.** Semgrep rule metadata
   (`confidence`, `likelihood`, `impact`, `cwe`, `owasp`) and Bandit's
   `issue_confidence` and `issue_cwe` are in the raw output, but
   `scanners.py` keeps only severity. Ranking by severity alone puts
   low-confidence pattern matches above high-confidence ones. This is the
   cheapest large accuracy win.
2. **No finding identity or deduplication.** The same issue reported by
   Semgrep and Bandit appears twice, and nothing links a finding across runs,
   so a false positive you rejected yesterday comes back today.
3. **No memory.** Every `scan` re-clones (`workspace.clone` deletes the old
   clone) and rescans everything, even when the commit hasn't changed.
4. **Authorization is conflated with eligibility.** `scope.check` treats
   "public with a SECURITY.md" as permission. That is a reasonable bar for
   reading public source, but not for anything active. There is no notion of
   approved methods, engagement expiry, or an audit log.
5. **The dependency audit gets full network access** (`--network bridge`)
   while the source is mounted. It only needs the OSV database. osv-scanner
   can download its database separately and then scan offline, which is
   both safer and cacheable. (Flags to be verified against the pinned
   osv-scanner version during M2.)
6. **Scanner and rule versions aren't recorded**, so results can't be
   reproduced or cached safely. The Semgrep rules are baked in at image build
   with no version record.
7. **AI context is a fixed ±30-line window.** It misses the enclosing
   function, imports, the route that reaches the code, and existing controls,
   which is exactly what decides whether a finding is real.
8. **No secret redaction.** Finding messages and code excerpts can contain
   secrets and go into reports and, with `--ai-fix`, to the API.
9. **Reports mix raw scanner output with conclusions.** There is no review
   status, no evidence, no limitations section, and no machine-readable
   report to build other formats from.
10. Smaller: scanners run strictly one after another; no lint or type check
    in CI; `notes.md` and `report.md` are built by separate code.

## 4. Target architecture

Adapt the existing package. New modules are added only where a real
responsibility appears; folders are introduced only when a module outgrows
one file.

```
jarvis/
  cli.py              existing commands kept; new: triage, review, history, bench
  pipeline.py         orchestrator: scope -> context -> scan -> normalize -> triage -> report
  scope.py            public-source eligibility (existing)
  authz.py            NEW  engagements, methods, expiry, fail-closed decisions
  auditlog.py         NEW  append-only JSONL log of every decision and action
  sandbox.py          existing, plus offline OSV database handling
  scanners.py         scanner definitions and version capture
  findings.py         NEW  pydantic Finding model, normalization, fingerprint, dedup
  redact.py           NEW  secret redaction for logs, reports and AI input
  memory.py           NEW  SQLite store: assessments, findings, verdicts, cache
  context.py          NEW  repo profile and per-finding context retrieval
  reasoning/          NEW  AI review: schema, prompt, cache, providers
    providers: none (default), manual, claude_code, anthropic_api (optional)
  report.py           NEW  JSON report as the source; Markdown and SARIF rendered from it
  fixes.py, ai.py     existing; ai.py folds into reasoning/ in M4
  bench/              NEW  benchmark harness and metrics
```

Data flow:

```
target -> authz (fail closed) -> clone/reuse -> context profile
       -> scanners (sandbox) -> normalize + fingerprint + dedup
       -> memory (carry over verdicts, skip cached) -> AI review (optional)
       -> JSON report -> Markdown / SARIF / notes.md
```

### Key decisions

- **D1 Pydantic is the one new core dependency.** It validates findings and
  AI output, and generates the JSON Schema passed to Claude Code's
  `--json-schema`. Everything else stays stdlib (`sqlite3`, `urllib`).
- **D2 AI never decides.** The model can suggest *suspected false positive*
  or *needs evidence*, never *confirmed*. Only a human command sets
  `human-confirmed-vulnerability` or `human-confirmed-false-positive`.
  Nothing is discarded: uncertain findings stay in the store and report.
- **D3 Authorization lives outside the model.** The AI provider gets a text
  bundle and returns JSON. It has no tools, no shell and no network beyond
  its own API.
- **D4 Claude Code runs isolated.** `claude -p` without `--bare` uses the
  subscription login, but it also loads hooks and MCP servers from the folder
  it runs in. So Jarvis **never runs it inside a target repo**. It runs from
  an empty temporary folder, with context piped on stdin and these flags:
  `--tools ""` (no built-in tools), `--disallowedTools "*"`,
  `--strict-mcp-config` (no MCP servers), `--setting-sources user`,
  `--no-session-persistence`, `--max-turns 1`,
  `--output-format json --json-schema <schema>`. Flags verified against the
  Claude Code docs on 2026-12-12; the provider checks `claude --version` and
  fails closed on anything unexpected.
- **D5 Static vs active testing.** Reading public source and auditing
  dependencies need only the existing public-source check. Anything that
  sends traffic to a running application (`dynamic`) needs an explicit
  engagement record and may only target a local lab Jarvis starts itself.
- **D6 Measure before claiming.** A baseline of the current version is
  recorded before M1 changes ranking or filtering.

## 5. Milestones

Order follows the agreed priorities: accuracy and safety first, then memory
and AI, then coverage. Each box is ticked only when implemented, tested and
documented.

### M1 Foundation: findings you can trust

- [ ] Benchmark harness (`jarvis bench`) that scores a `summary.json` against
      a labeled ground-truth file: precision, recall, false-positive rate,
      duplicate rate, per CWE. Works on today's output, so a baseline can be
      taken before anything else changes.
- [ ] Labeled fixture corpus in `bench/fixtures/`: small apps per language
      with known vulnerabilities **and** look-alike safe code (parameterized
      SQL, escaped output, `shell=False`). Recorded scanner outputs for it as
      golden files, so CI tests scoring without Docker.
- [ ] Owner records the baseline on the fixture corpus and OWASP
      BenchmarkPython (commands in section 9).
- [ ] `findings.py`: pydantic `Finding` with id, fingerprint, repo, commit,
      scanner name and version, path, line, CWE, category, scanner severity,
      scanner confidence, evidence, review status, human status.
- [ ] Normalization that keeps Semgrep `confidence`/`cwe`/`owasp` and Bandit
      `issue_confidence`/`issue_cwe`. Ranking by severity *and* confidence.
- [ ] Fingerprint: scanner-independent key from path, CWE and the normalized
      code of the matched lines (not the line number, so it survives edits
      elsewhere in the file).
- [ ] Cross-scanner dedup: same file, overlapping lines and same CWE family
      merge into one finding that lists every scanner that saw it.
- [ ] Scanner version capture at `jarvis setup` (tool versions, rules commit,
      image digest), stored with every assessment.
- [ ] `redact.py`, applied to every report and every AI request; tests with
      real-format AWS, GitHub, Slack, private-key and generic high-entropy
      samples.
- **Measure:** duplicate rate and precision on the fixture corpus, before
  and after.

### M2 Authorization and hardening

- [ ] `authz.py`: engagements in `engagements.toml` (target, program or
      policy URL, allowed methods `static`/`dependency`/`dynamic`, expiry,
      notes). Public-source eligibility from `scope.py` still allows
      `static` and `dependency` with no file needed; `dynamic` always needs
      an unexpired engagement. Unknown or expired means refuse.
- [ ] `auditlog.py`: append-only JSONL of scope decisions, commands run,
      AI requests (hashes, not content) and report writes.
- [ ] OSV database downloaded in a container **without** the source mounted,
      then the scan itself runs with `--network none`.
- [ ] Emergency stop: Ctrl-C and a `STOP` file both stop running containers
      by label and mark the assessment incomplete.
- [ ] Security policy tests: every refusal path, expiry, denylist,
      no-network flags present on every static scanner command.

### M3 Memory and incremental work

- [ ] `memory.py` (SQLite, one database per workdir, rows keyed by repo so
      targets stay isolated): assessments, findings by fingerprint, human
      verdicts, scanner versions, timings, AI cache, checkpoints.
- [ ] Skip the scan when commit, scanner versions and config are unchanged;
      reuse the existing clone with a hardened fetch instead of re-cloning.
- [ ] Carry human verdicts forward by fingerprint. A confirmed false
      positive is reported in its own section, never re-raised as new.
- [ ] `jarvis triage <id> --status ...` and `jarvis history <repo>`.
- [ ] Assessment states: complete, incomplete (a scanner failed or timed
      out), interrupted (resumable from the last checkpoint).
- **Measure:** wall time of a second scan of an unchanged repo; cache hit rate.

### M4 Context and AI review

- [ ] Repo profile (deterministic, no AI): languages, frameworks from
      manifests and lockfiles, entry points (routes, CLI, handlers), auth
      middleware and decorators, config files, databases, Dockerfiles and IaC.
- [ ] Per-finding context: enclosing function, imports, callers and the
      route that reaches it where found, and nearby validation or auth
      checks, within a character budget. Starts with lightweight parsing;
      tree-sitter only if the benchmark shows it's needed.
- [ ] Review schema (pydantic): verdict, confidence, facts with file:line
      evidence, assumptions, missing information, controls considered,
      impact, remediation. Evidence that cites lines not in the bundle is
      rejected as unsupported.
- [ ] Providers: `none` (default); `manual` (writes review packs to disk for
      an interactive Claude Code session, then `jarvis review import`);
      `claude_code` (isolated `claude -p`, decision D4); `anthropic_api`
      (optional extra, off by default, absorbs today's `--ai-fix`).
- [ ] Cache by fingerprint, context hash, prompt version and model, so the
      same code is never sent twice. Batch several findings per call to save
      subscription usage. Budgets: max findings, max characters per run.
- [ ] Prompt-injection tests: code comments and strings that try to change
      the verdict or output format.
- **Measure:** false-positive rate with AI review vs without, on the fixture
  corpus, with a recorded set of real reviews; subscription calls per scan.

### M5 Reporting

- [ ] `report.json` as the single source (pydantic model). `report.md`,
      `notes.md` and SARIF are rendered from it.
- [ ] Sections: executive summary, scope and authorization, method, app
      profile, coverage and scanner versions, human-confirmed findings,
      unverified findings (scanner observations), suspected and confirmed
      false positives, evidence, remediation, limitations, timings, AI usage.
- [ ] Small versioned reference data: CWE id to name, CWE to OWASP Top 10,
      with source URLs. No copied standard text; OSV data stays live.

### M6 Coverage and performance

- [ ] Gitleaks for secrets (output redacted before storage).
- [ ] Incremental Semgrep on changed files when a cached full scan exists.
- [ ] Bounded parallel scanners (default 2) within the existing CPU and
      memory limits.
- [ ] Variant hunting: for advisories `discover` already collects, fetch the
      fix commit and look for the same pattern elsewhere in the repo.
- [ ] CodeQL as an optional scanner (large image; opt-in).
- **Measure:** recall on the fixture corpus; scan time on a large repo.

### M7 Local-lab dynamic validation (only after M1 to M6)

- [ ] OWASP ZAP baseline and Schemathesis against apps Jarvis starts in an
      isolated container network with no internet: Juice Shop, WebGoat,
      crAPI, or the owner's own app. Targets outside that network are
      refused in code, not by the model.
- [ ] Evidence capture (requests and responses, redacted) and cleanup.

## 6. Not doing (and why)

- **No testing of live third-party systems.** Public-repo work stays static.
  Dynamic testing is limited to local labs.
- **No multi-agent setup.** One reasoning step with deterministic
  orchestration, as specified.
- **No automatic report submission or disclosure.** Jarvis drafts; you send.
- **No big folder reshuffle.** Modules move only when they outgrow a file.
- **No new scanners before M1 is done**, except as noted in M6.
- **Running Claude Code inside a target repo is never allowed** (D4).

## 7. Things to watch

- `claude -p` usage counts toward your plan's usage limits. Batching and
  caching (M4) keep this down; budgets stop runs that would use too much.
- Using `--bare` would skip the repo-loading risk but requires an API key,
  so it isn't used.
- Benchmarks of AI review use your subscription. A small labeled sample is
  enough to compare; the full OWASP Benchmark is for scanner-only runs.

## 8. What can't be verified in the development workspace

No Docker and no Claude Code login there. So:

- Container runs, real scanner output, real timings: run by the owner.
- Claude Code provider: unit-tested with a fake `claude` binary that checks
  the exact flags and returns recorded output; one real run by the owner per
  milestone that touches it.
- Each PR lists what was and wasn't verified.

## 9. Owner runbook

Prerequisites: Python 3.11+, Git, Docker or Podman running, and for AI review
Claude Code logged in with your subscription (`claude` works in a terminal).

```bash
git pull && pip install -e ".[dev]"
jarvis setup                          # rebuild the scanner image after M1/M2

# Baseline: after the first M1 pull request (the benchmark harness and
# fixtures) and before the ones that change ranking or filtering
jarvis audit bench/fixtures/python -o bench/out/baseline-python
jarvis bench bench/out/baseline-python/scans/summary.json \
             bench/fixtures/python/expected.json
```

Exact commands for each milestone are added to this section as they land.

## 10. Progress log

| Date | Milestone | Notes |
|:--|:--|:--|
| 2026-12-12 | M0 | Repository review and this plan. |
