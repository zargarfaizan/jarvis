# Jarvis: Step-by-Step Guide

This guide walks through one full research cycle, from installing Jarvis
to reporting a vulnerability, and shows what you will see at each step.

The examples come from a real test scan of [Flask](https://github.com/pallets/flask)
(commit `49943b5`). The semgrep and bandit results are real. The scope
check and dependency audit outputs are representative examples of the format.

---

## The big picture

```
 discover ──▶ check ──▶ scan ──▶ triage ──▶ dedup ──▶ report ──▶ clean
 (find        (is it     (sandboxed  (by hand)  (by hand)  (by hand)  (delete
  targets)     allowed?)  scanners)                                   clone)
```

Jarvis automates the first three steps and the last one. Triage, dedup and
reporting are done by you, because only a human can confirm a real
vulnerability.

**What you end up with:** a ranked list of candidate projects, a folder per
scanned project with a `notes.md` report, and, if you find a real bug, a
private advisory filed with the maintainers.

---

## Step 1: Install

**You need:** Python 3.11 or newer, Git, and Docker Desktop (or Podman),
running.

```bash
git clone https://github.com/zargarfaizan/jarvis.git
cd jarvis
pip install -e .
jarvis --version
```

**Outcome:**

```
jarvis 0.1.0
```

## Step 2: Build the scanner sandbox (one time)

```bash
jarvis setup
```

This builds a Docker image called `jarvis-scanner` containing semgrep,
bandit, flawfinder, osv-scanner and a local copy of the semgrep security
rules. It takes a few minutes the first time.

**Outcome:**

```
building jarvis-scanner:latest with docker...
...
done
```

You only repeat this to update the scanners and rules.

## Step 3: Add a GitHub token (recommended)

Without a token, GitHub allows 60 requests an hour, which runs out quickly.
With one, the limit is 5,000.

1. On GitHub, go to **Settings → Developer settings → Personal access
   tokens → Fine-grained tokens → Generate new token**.
2. Give it read access to **public repositories** only. No other
   permissions are needed.
3. Set it in your terminal:

```bash
export GITHUB_TOKEN=github_pat_xxxxxxxx      # macOS / Linux
setx GITHUB_TOKEN github_pat_xxxxxxxx        # Windows (new terminal after)
```

If you use the GitHub CLI, `gh auth login` works instead.

Never commit your token or paste it into an issue.

---

## Step 4: Discover targets

Find projects that publish security advisories often. They have an active
security team and a history of real bugs, which makes them good targets.

```bash
jarvis discover --days 365 --min 3 -o targets.csv
```

| Option | Meaning |
|:--|:--|
| `--days 365` | look at advisories from the past year |
| `--min 3` | only list repos with at least 3 advisories |
| `-o targets.csv` | where to save the list |

**Outcome:** a spreadsheet you can open in Excel or Google Sheets.

```
wrote 412 repositories to targets.csv
```

| repo | advisories | last_published | ecosystems | severities | ids |
|:--|--:|:--|:--|:--|:--|
| owner/project-a | 14 | 2026-11-30 | pip | high:5;moderate:9 | CVE-2026-...;GHSA-... |
| owner/project-b | 9 | 2026-12-02 | npm | critical:1;high:3;moderate:5 | ... |

**How to pick from the list:** smaller codebases, languages you can read,
and a recent `last_published` date are best. Parsers, file-format
handlers, network protocols and authentication libraries tend to have the
most bugs. Very famous projects are already heavily researched.

## Step 5: Check scope

Before scanning, confirm the project allows security research and tells
you how to report.

```bash
jarvis check pallets/flask someone/old-tool
```

**Outcome:**

```
pallets/flask: IN SCOPE
  policy:  https://github.com/pallets/.github/blob/HEAD/SECURITY.md
  report:  GitHub private vulnerability reporting: https://github.com/pallets/flask/security/advisories/new
someone/old-tool: OUT OF SCOPE
  x repository is archived (no one to report to)
  x no security policy found, so there is no documented scope or reporting channel
```

**Always open the policy link and read it.** It may exclude parts of the
project, ask for a specific email address, or set rules about testing.
Jarvis checks that a policy exists; you check what it says.

Jarvis refuses a repo that is private, archived, disabled, a fork, on your
denylist, or has no security policy.

## Step 6: Scan

```bash
jarvis scan pallets/flask
```

Jarvis checks scope again, makes a shallow clone with Git hooks off, works
out which languages are present, and runs the matching scanners inside the
sandbox.

**Outcome:**

```
[1/4] checking scope for pallets/flask
[2/4] cloning (shallow, hooks off)
[3/4] running 3 scanner(s) in docker sandbox
      semgrep (offline)
      bandit (offline)
      osv-scanner (online, dependency lookup only)
[4/4] writing notes.md
11 finding(s); notes in work/pallets__flask/notes.md
```

Everything for this target is saved in one folder:

```
work/pallets__flask/
├── scope.json      scope check result and reporting channel
├── notes.md        the report you read (Step 7)
├── clone/          the project's source code
└── scans/          raw scanner output (JSON), plus summary.json
```

## Step 7: Read the results

Open `work/pallets__flask/notes.md`. Here is the real one from the Flask
test scan, trimmed slightly:

> **pallets/flask**
>
> | | |
> |:--|:--|
> | Commit | `49943b5a94413a530761350f04e896f76e8d620e` |
> | Security policy | https://github.com/pallets/.github/blob/HEAD/SECURITY.md |
> | Report through | GitHub private vulnerability reporting |
> | Languages | python (83) |
> | Lockfiles | requirements.txt, uv.lock |
>
> | Scanner | Status | Findings | Network |
> |:--|:--|--:|:--|
> | semgrep | ok | 4 | none |
> | bandit | ok | 7 | none |
> | osv-scanner | ok | 0 | lookup only |
>
> **Top findings (11 of 11)**
>
> - **HIGH** `B324 hashlib` (bandit) at `src/flask/sessions.py:281`: Use of weak SHA1 hash
> - **WARNING** `eval-detected` (semgrep) at `src/flask/cli.py:1022`: Detected the use of eval()
> - **MEDIUM** `B307` (bandit) at `src/flask/cli.py:1022`: Use of possibly insecure function
> - **WARNING** `exec-detected` (semgrep) at `src/flask/config.py:209`: Detected the use of exec()
> - **MEDIUM** `B102 exec_used` (bandit) at `src/flask/config.py:209`: Use of exec detected
> - **WARNING** `explicit-unescape-with-markup` (semgrep) at `src/flask/json/tag.py:188`: possible XSS
> - **MEDIUM** `B704` (bandit) at `src/flask/json/tag.py:188`: Potential XSS with Markup
> - **WARNING** `insecure-hash-algorithm-sha1` (semgrep) at `src/flask/sessions.py:281`
> - **LOW** `B105` (bandit) at `src/flask/app.py:209`: Possible hardcoded password: 'None'
> - **LOW** `B105` (bandit) at `src/flask/app.py:210`: Possible hardcoded password: 'None'
> - **LOW** `B110` (bandit) at `src/flask/config.py:163`: Try, Except, Pass detected

**How to read it:**

- **Severity** is the scanner's guess, not a verdict. Start with HIGH and
  WARNING.
- **Two scanners flagging the same line** (like `cli.py:1022` above) means
  it is worth a look, not that it is a bug.
- **Network "none"** confirms the static scans ran with no internet access.
- **osv-scanner findings** are known CVEs in the project's dependencies.
  These are usually already public, so they are rarely new reports, but
  they can point to code that uses a vulnerable library.

## Step 8: Triage by hand

For each finding, open the file at that line in `clone/` and ask:

1. **Can untrusted input reach it?** Data from a web request, an uploaded
   file or a network message is untrusted. The developer's own config
   file is not.
2. **What could an attacker do?** Run code, read data, crash the service?
3. **Is it intended behaviour that the documentation explains?**

**Worked example, using the real Flask findings:**

| Finding | What the code does | Untrusted input? | Verdict |
|:--|:--|:--|:--|
| `eval` at `cli.py:1022` | runs your `PYTHONSTARTUP` file when you start `flask shell` | No, it's the developer's own file on their own machine | false positive |
| `exec` at `config.py:209` | loads the app's own Python config file (`from_pyfile`), by design | No, the app author chooses the file | false positive |
| SHA1 at `sessions.py:281` | default digest for signing session cookies with HMAC | Cookie is attacker-supplied, but HMAC-SHA1 is not broken by SHA1 collisions and the digest is configurable | false positive |
| `Markup` at `json/tag.py:188` | rebuilds safe HTML from signed session data | Only if the attacker can forge a signed cookie, which needs the secret key | false positive |
| hardcoded password at `app.py:209` | a setting whose default value is `None` | No | false positive |

**Result: 11 findings, 0 real vulnerabilities.** That is normal for a
mature, heavily reviewed project. Most scans end this way. The value is in
scanning many projects quickly and spending your time on the few findings
that survive this step.

Write your verdicts in the **Triage** table at the bottom of `notes.md`.
That table is your record of what you checked.

## Step 9: Confirm and check for duplicates

If a finding survives triage:

1. **Reproduce it safely.** Build a small proof of concept in a disposable
   container or VM. Never test against someone's live website or service.
2. **Check it hasn't been reported.** Look at:
   - the project's advisories: `https://github.com/<owner>/<repo>/security/advisories`
   - NVD: search the project name at https://nvd.nist.gov
   - the project's changelog and recent commits, since bugs are sometimes
     fixed quietly
3. **Classify it:**
   - **duplicate**: same bug as a published advisory. Stop here.
   - **variant**: same kind of bug in a code path the earlier fix missed.
     Report it and mention the earlier advisory.
   - **novel**: not covered before. Report it.

## Step 10: Report

Use the channel in the **Report through** line of `notes.md`.

**With GitHub private vulnerability reporting** (preferred, because GitHub
can assign a CVE automatically):

1. Open the link, for example `https://github.com/<owner>/<repo>/security/advisories/new`.
2. Fill in the form:

| Field | What to write |
|:--|:--|
| Title | bug type and location, e.g. "Path traversal in `send_file` via crafted filename" |
| Ecosystem / package | where users install it from, e.g. `pip` / `flask` |
| Affected versions | e.g. `<= 3.1.0` |
| Severity / CVSS | use the calculator at https://www.first.org/cvss/calculator/3.1 |
| CWE | the weakness type, e.g. CWE-22 Path Traversal |
| Description | what is wrong, how to reproduce it step by step, the impact, and a suggested fix |

**Otherwise**, follow the security policy, usually a `security@` email.

Then:

- Keep a copy of the report and all replies, outside this repo.
- If there is no reply after 30 days, send a polite follow-up.
- Don't publish details until the maintainers have released a fix or
  agreed a disclosure date. 90 days is the common default.

**Outcome:** the maintainer confirms and fixes the bug, and a CVE is
published crediting you.

## Step 11: Clean up

When you are finished with a project:

```bash
jarvis clean pallets/flask
```

**Outcome:**

```
removed clone, scans; kept notes.md and scope.json
```

`notes.md` stays as your record, so you won't re-check the same project by
accident.

---

## Settings

Copy `jarvis.example.toml` to `jarvis.toml` to change settings.

| Setting | Default | Use it to |
|:--|:--|:--|
| `workdir` | `work` | store results elsewhere |
| `scope.denylist` | empty | block repos that are out of scope or asked not to be scanned |
| `scope.require_security_policy` | `true` | only turn off if you have confirmed scope another way |
| `sandbox.runtime` | `auto` | force `docker` or `podman` |
| `sandbox.timeout_seconds` | `1800` | allow more time per scanner on huge projects |

## Command summary

| Command | What it does | Exit code |
|:--|:--|:--|
| `jarvis setup` | builds the scanner image | 0 ok, 2 error |
| `jarvis discover` | ranks repos by recent advisories | 0 ok, 2 error |
| `jarvis check <repo>...` | scope check, no cloning | 0 in scope, 3 out of scope |
| `jarvis scan <repo>` | scope check, clone, scan, write notes | 0 ok, 3 out of scope |
| `jarvis clean <repo>` | delete clone and raw scans | 0 ok |

`<repo>` can be `owner/name` or a full GitHub link.

## Troubleshooting

| Message | Fix |
|:--|:--|
| `no working container runtime found` | start Docker Desktop (or Podman) and try again |
| `scanner image jarvis-scanner:latest not found` | run `jarvis setup` |
| `GitHub rate limit or permission error` | set `GITHUB_TOKEN` (Step 3), or wait an hour |
| `OUT OF SCOPE ... no security policy found` | pick another project; don't scan without a disclosure policy |
| `warning: these scanners did not finish` | see the Scanners table in `notes.md`; for timeouts, raise `sandbox.timeout_seconds` |
| `0 finding(s)` | normal for small or clean projects, or if no supported language was found |

## Rules to always follow

- Only public open-source code, within the project's published scope.
- Never test against systems you don't own.
- Scanner output is a lead, never a report on its own.
- Check for duplicates before reporting.
- Report privately first. No public disclosure before a fix.
