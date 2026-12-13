# Competitive analysis: Strix and ARTEX

Written 2026-12-13, corrected the same day (model and subscription support,
see section 2). The goal is to learn design principles, not to copy either
project. Jarvis aims to be an **evidence-driven AI application security
engineer that developers can trust**. Its intended differentiators are
**accuracy, evidence quality, privacy, affordability, simplicity, and the
ability to work fully without AI**.

## 1. Method and limits

- **Read-only.** Based on each project's public README and documentation.
  Neither project was cloned, installed or run. No code was copied.
- **ARTEX caution.** The owner has reported that public ARTEX forks contain
  backdoors. Nothing from ARTEX or its forks should be installed outside a
  disposable VM, and only from the upstream repository after checking the
  release. The current `BaaRai/ARTEX` page describes itself as a community
  continuation of `Autumn-27/ARTEX`; the history of the original project
  was not verified here.
- **Snapshot.** Pages as published between 2026-11-11 and 2026-12-12 (see
  Sources). Details marked "not documented" may exist in their code.
- **No head-to-head numbers.** Both tools center on dynamic testing with
  paid model usage; Jarvis is static-first. A fair benchmark comparison
  would need running them, which is a separate decision (see section 8).

## 2. Snapshot

| | Strix | ARTEX | Jarvis (today) |
|:--|:--|:--|:--|
| Positioning | Autonomous AI pentest agents that find, validate and fix | Self-hosted autonomous pentest platform that "keeps its receipts" | Static, scope-checked vulnerability research and own-code audit |
| License | Apache-2.0 | AGPL-3.0 | MIT |
| Shape | Python CLI and TUI, Docker sandbox (Kali-based), local viewer, optional cloud | Single Go binary with embedded web UI, PostgreSQL, Docker Compose | Python CLI, Docker or Podman scanner image |
| Testing style | Dynamic first; white-box static triage to pick what to validate | Dynamic; planner plus tool-running workers | Static analysis and dependency audit only |
| AI | Required. Any LiteLLM model, including **local models** (Ollama, LM Studio through `LLM_API_BASE`); a metered API key **or sign-in with a ChatGPT Plus/Pro subscription** | Required. Anthropic, OpenAI, OpenAI-compatible endpoints, **local Ollama**, Bedrock-style gateway; failover across profiles | Optional. Paid API only for `--ai-fix` today; review through the user's own Claude subscription planned (M4) |
| Targets | Folders, repos, URLs, OpenAPI, Postman | Domains, hosts, apps (asset graph) | Public GitHub repos, local folders |

**Cost and privacy, stated fairly.** Both projects can run without paying
per call: with a local model (Ollama, LM Studio), and in Strix's case also
with a ChatGPT subscription. A local model also keeps code on the user's
machine. So "free to run" and "private" are not unique to Jarvis. What is
different is that both projects *need* a model to do their core work,
while Jarvis's scanning, merging, evidence, reports and benchmark work
with no model at all, and its AI step is an optional, measured layer on
top. Whether a local model is accurate enough for security review is an
open question that Jarvis's benchmark can answer (see A11).

## 3. Side by side

| Area | Strix | ARTEX | Jarvis |
|:--|:--|:--|:--|
| **Architecture** | Graph of specialized agents (recon, exploitation, post-exploitation) sharing discoveries; knowledge "skills" per area | Planner splits goals into intents; workers (3 per task by default) run tools; deterministic orchestration around the model | Deterministic pipeline; no agents; AI planned as one optional review step |
| **Developer experience** | One-line install, `strix --target ./app`, PR quick mode, exit codes 0/1/2, `--fail-on`, startup env checks, local viewer, skills for coding agents | One-click installer or Compose, web UI with setup token; Docker Desktop on macOS/Windows needs an extra overlay file | `pip install`, `jarvis setup`, `jarvis doctor`, `audit --changed-since`, SARIF, exit code 4 on gate |
| **Application context** | White-box "source-aware mapping" and static triage before dynamic tests; context compression between turns | Asset graph plus per-task exploration graph (goal, intent, fact, finding, hint); workers can search each other's traces | Repo profile and per-finding context planned (M4); today a fixed excerpt |
| **Evidence** | PoC exploits and reproduction steps; HTTP traffic through Caido proxy | Captured request and response per finding; `verified` only with bound proof and verbatim quotes; proof strength shown; retester re-runs findings | Scanner observations kept as evidence per issue (M1); no exploitation by design |
| **Finding identity** | LLM judges duplicates (separate cheap model) | Not documented | Deterministic CWE-family merge and code fingerprints (M1) |
| **Reporting** | Report Markdown, per-finding Markdown, JSON, CSV, SARIF 2.1.0, `run.json` with cost | Findings with status and proof strength; evidence archives, traffic encrypted at rest | `report.md`, SARIF, `summary.json`; `report.json` source of truth planned (M5) |
| **AI integration** | Central; any LiteLLM provider or a local model; ChatGPT subscription sign-in; reasoning effort set by scan mode; memory compressor | Central; hosted or local (Ollama) models; multiple profiles with failover; token accounting including cache reads | Optional; schema-validated JSON planned; analyst and challenger review (M4) |
| **Efficiency** | Scan modes from minutes to hours; diff-scoped PR scans; USD budget with warnings and reserve for the root agent | Task and per-intent token and turn budgets; refuses to start work the budget can't cover; per-host request rates | Static scanners only; caching and incremental scans planned (M3, M6) |
| **Security controls** | Warnings to test only authorized targets; API-spec hosts treated as in scope; proxy allow and deny lists; target folder mounted **writable**; telemetry **on by default** | Scope rows and a target gate (logged with operator and old/new value); command approval rules (string, regex, argv prefix); "turbo" auto-approve is logged and can't bypass deny rules; nonce-tagged boundary around tool output; encrypted secrets | Public-source scope check (fail-closed); read-only source; no network for static scanners; redaction; engagements, audit log and hostile-repo tests planned (M2) |

## 4. What they do better today

1. **Evidence standard (ARTEX).** "Verified" requires bound proof and
   verbatim quotes, and reports show proof strength next to status. This
   is the right bar for trust.
2. **Re-testing (ARTEX).** A retester re-runs a finding after a fix and
   records still reproducible, fixed, or cannot confirm, keeping the
   original evidence.
3. **Developer workflow (Strix).** One command to start, PR-scoped quick
   scans, clear exit codes, a local viewer, and skills that plug into
   coding agents developers already use.
4. **Prioritizing with static triage (Strix).** Static findings choose
   what to validate, instead of reporting everything equally.
5. **Budgets that fail safely (both).** ARTEX won't start work its budget
   can't finish; Strix reserves budget for the coordinating agent and warns
   at thresholds.
6. **Untrusted-output boundary (ARTEX).** Tool output framed between
   per-session nonce markers, cheap (about 154 bytes per result), on by
   default.
7. **Logged control changes (ARTEX).** Every scope-gate change records who,
   from where, and the old and new value.
8. **Output formats (Strix).** Per-finding files plus JSON, CSV and SARIF,
   and a run summary with usage.

## 5. Where Jarvis should deliberately differ

| Choice | Why |
|:--|:--|
| Static-first; dynamic only in local labs (M7) | Most of the target audience is public open source. Static work needs no permission beyond reading public code; dynamic work against third parties does. |
| Deterministic dedup, not model-judged | Same input gives the same answer, it costs nothing, and it can be tested. A model can add a *suggestion* later, never a silent merge. |
| Read-only source mounts | Strix mounts the target writable. A scanner has no reason to change the code it reads. |
| No telemetry | Strix enables telemetry by default. Jarvis sends nothing anywhere except the scanner's dependency lookup and, when the user opts in, Claude. |
| AI optional, never required | Both competitors need a model for their core work, though either can use a free local model and Strix can use a ChatGPT subscription. Jarvis's core (scan, merge, evidence, report, benchmark) needs no model (R7); AI review is an optional layer, measured separately (R25). |
| Accuracy measured on labeled data, with a holdout set | Neither project's public README or docs (as of the snapshot) report measured precision and recall. This is where Jarvis can earn trust. |
| Nothing auto-confirmed | ARTEX's retester can mark a finding fixed automatically. Jarvis lets the AI or a rescan *suggest* "fixed"; only a person confirms (D2). |
| Scope enforced in code, not documentation | Strix's authorization is mainly a warning. Jarvis refuses in `authz.py` before any action (D3). |

## 6. Principles to adopt, independently implemented

Each is written from the principle, not their code. Complexity: low means
under a day and no new dependency.

| # | Principle | Benefit | Complexity | Where | Decision |
|:--|:--|:--|:--|:--|:--|
| A1 | Evidence strength: each issue states what supports it (scanner match, code context, AI with verbatim quotes, human). "Verified" only with a human decision. Quotes must appear verbatim in the evidence bundle. | Trust; makes R12 and R14 visible | Low | M4 (quote check), M5 (shown in reports) | Adopt |
| A2 | Re-verify on rescan: if an issue's fingerprint disappears, mark it "possibly fixed" and keep the history; a person confirms "remediated". | Closes the loop without auto-confirming | Low | M3 | Adopt |
| A3 | Nonce-tagged untrusted boundary around code and scanner text sent to the model. | Prompt-injection resistance, cheap | Low | M4 | Adopt |
| A4 | Pre-flight budget check: don't start a review the remaining budget can't finish; reserve room to write the report. Budgets count calls and tokens, not dollars, on the subscription path. | No half-finished runs; works with D7 pause and resume | Low | M4 | Adopt |
| A5 | Log every scope or engagement change with old and new value. | Auditable authorization | Low | M2 | Adopt |
| A6 | Ship a Claude Code skill that drives `jarvis review` (manual provider). | Uses the developer's own Claude session at no extra cost; fits D4 to D6 | Low to medium | M4 | Adopt |
| A7 | Per-finding Markdown plus `report.json`, CSV and SARIF; a run summary with timings and usage. | Easy to read, diff and import | Low | M5 | Adopt |
| A8 | PR mode that auto-detects the base branch in CI, with documented exit codes and `--fail-on`. | Drop-in CI gate | Low | M6 | Adopt |
| A9 | Static triage ranks what gets AI review first (and later, what a lab test validates). | Spends limited subscription usage where it matters | Medium | M4, M7 | Adopt |
| A10 | Mode time expectations (quick: minutes; standard; comprehensive) shown before a run. | Sets expectations | Low | M3 | Adopt |
| A11 | Optional local-model provider (OpenAI-compatible endpoint such as Ollama), alongside the Claude Code provider. Code never leaves the machine. Kept only if the benchmark's `reviewed` layer shows it doesn't lower recall. | Privacy and affordability for people without a Claude subscription | Low to medium (plain HTTP, no new dependency) | M4 | Evaluate |
| R1 | Multi-agent graph | | High | | Reject (plan section 7) |
| R2 | Model-judged deduplication | | Medium | | Reject (non-deterministic, uses quota) |
| R3 | Asset and exploration graphs in a database server | | High | | Defer; SQLite memory (M3) covers code review |
| R4 | Encrypted evidence at rest | | Medium | | Defer; reconsider when M7 captures traffic |
| R5 | Per-host request rate governor | | Medium | | Defer to M7, lab targets only |
| R6 | Writable target mount, default-on telemetry | | | | Reject |

## 7. Licensing obligations

- **No code from either project is used.** Ideas and design principles are
  not covered by copyright; everything above is implemented from scratch.
- **Strix, Apache-2.0.** Code could be reused with the license text kept,
  any NOTICE file kept, and changes marked. Not needed today.
- **ARTEX, AGPL-3.0.** Copying ARTEX code into Jarvis would require
  releasing Jarvis under the AGPL. **Do not copy ARTEX code**, including
  prompts and configuration text.
- **Already in Jarvis's image:** the Semgrep community rules (Semgrep Rules
  License v1.0: usable, not resold as a service; already noted in the
  README) and Semgrep, Bandit, Flawfinder and osv-scanner as separate tools
  inside the image, not linked into Jarvis.
- **Process from now on:** before reusing any third-party code, data or
  benchmark, record its license, obligations and decision in a
  `THIRD_PARTY_NOTICES.md`, and check it in the pull request review.

## 8. Comparing results fairly (later, owner's decision)

A head-to-head run would mean installing Strix (and, if ever, ARTEX only
in a disposable VM) and either paying for model usage or running a local
model, whose results may differ from hosted ones. If wanted, it fits after
M4: run each tool on the same labeled corpus, including the holdout set,
and compare precision, recall, time and cost. Until then, no claims about
being more accurate than either.

## Sources

- [usestrix/strix README](https://github.com/usestrix/strix) (stored copy 2026-11-11)
- [Strix AGENTS.md](https://raw.githubusercontent.com/usestrix/strix/main/AGENTS.md)
- [Strix documentation, full text](https://docs.strix.ai/llms-full.txt) (stored copy 2026-12-12)
- [Strix architecture overview, DeepWiki](https://deepwiki.com/usestrix/strix/2-architecture-overview)
- [BaaRai/ARTEX README](https://github.com/BaaRai/ARTEX) (stored copy 2026-12-12)
