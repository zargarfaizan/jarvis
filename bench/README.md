# Benchmark

Measures how accurately Jarvis finds real vulnerabilities, how often it
raises false alarms, and what it costs in time and memory. Every change
that claims to improve accuracy has to show numbers from here.

## What's in this folder

| Path | What it is |
|:--|:--|
| `fixtures/python/`, `fixtures/javascript/` | Small apps written for this benchmark. Each function is either a real vulnerability or a safe look-alike of one (a parameterized query next to an injectable one, `shell=False` next to `shell=True`). |
| `fixtures/*/expected.json` | The answer key: which line ranges are vulnerable, which are safe, and which pinned dependencies have known advisories. |
| `golden/*/` | Scanner output recorded from the fixtures, so CI can test scoring without Docker. See each folder's README. |
| `out/` | Your local runs (gitignored). |

The answer key is kept **out of the source files** on purpose. When AI
review arrives (milestone M4), the model must not be able to read the
answers in comments. A test enforces this.

## Running it

```bash
jarvis setup                                  # once, or after pulling scanner changes
jarvis bench run --name baseline              # scans every fixture app (needs Docker or Podman)
jarvis bench history                          # every saved run, live and recorded
jarvis bench compare bench/out/a/results.json bench/out/b/results.json
```

`compare` exits with code 1 if recall dropped or any previously found case
is now missed, so it can gate a change.

Every `bench run` is also saved to `bench/history/` (commit these files)
and compared with the last comparable run: same dataset (`--dataset dev`
or `holdout`), same cache state (`--cache cold` or `cached`) and same
layer. A recall drop or newly missed case makes the run exit with code 1.
`jarvis bench history` lists past runs. Results are broken down per
language and per vulnerability category as well as overall.

To score results you already have, without scanning:

```bash
jarvis bench score path/to/.jarvis bench/fixtures/python/expected.json
```

## Layers

The same run can be scored at different stages, so each step's effect is
visible on its own:

| Layer | What is scored |
|:--|:--|
| `raw` | every scanner observation, as reported: what Jarvis reported before M1 |
| `issues` | after normalization and merging into issues (M1) |
| `reviewed` (M4) | after AI review labels, scored separately from scanner-only results |

```bash
jarvis bench score .jarvis bench/fixtures/python/expected.json --layer raw
```

`bench run` scans once and scores both `raw` and `issues` (change with
`--layers`), saves both to history, and prints them side by side.

## External benchmark and holdout set

```bash
jarvis bench external benchmarkpython --dataset dev      # day-to-day
jarvis bench external benchmarkpython --dataset holdout  # milestone ends only
```

OWASP BenchmarkPython (GPL-3.0, 1,230 labeled cases in 14 categories) is
downloaded at run time, pinned to a commit, and never copied into Jarvis.
Its cases are split by a hash of their name: about 4 in 5 go to **dev**,
1 in 5 to **holdout**. The split can't be hand-picked and is the same
everywhere. Tune only on dev; holdout is scored when a milestone merges
and reported as is.

## Cold and cached runs, and modes

`--cache cold` (default) starts with empty caches. `--cache cached` warms
them with one unscored pass, then measures a second. `--mode quick`
benchmarks quick mode. Each is recorded separately in history and only
compared with runs of the same kind (dataset, cache state, mode, layer,
completeness). The benchmark never reads or writes your real memory, so
your own triage verdicts can't change its score.

## Reading a result

Every result has three parts, kept apart on purpose:

- **Scanner coverage** at the top: each scanner is `ok`, `failed`, `timed
  out`, `not applicable` (no matching files) or `not recorded`. If any
  scanner failed, the run is marked incomplete and the cases it covers are
  *not assessed*.
- **Detection accuracy**: whether real vulnerabilities were found and
  safe code left alone, per labeled case.
- **Report noise**: how many items a person has to read. Merging
  duplicates improves this and **cannot** change detection accuracy.

Each result also records the environment: Jarvis commit (and whether it
had local changes), scanner and rule versions, image id, scanner commands
and settings (with a hash), OS, architecture, CPUs, memory, Python and
container runtime versions.

## What the numbers mean

Scoring is per labeled case, because that's what a reviewer cares about.

| Outcome | Meaning |
|:--|:--|
| True positive | A vulnerable case got at least one finding |
| False negative | A vulnerable case got none (a miss) |
| False positive | A safe case got at least one finding (a false alarm) |
| True negative | A safe case got none |
| Not assessed | The scanner for that kind of case didn't run, for example the dependency audit had no network. Left out of every metric, so an incomplete run never looks like a recall drop. |

| Metric | Formula |
|:--|:--|
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1 | harmonic mean of precision and recall |
| False-positive rate | FP / (FP + TN) |
| False-negative rate | FN / (FN + TP) |
| Finding-level precision | findings inside vulnerable cases / all findings |
| Duplicate rate | extra findings on an already-hit case / findings inside cases |
| Unlabeled findings | findings outside every labeled case; noise in a fully labeled app |

Resource numbers come from the scanner container itself: wall time per
scanner, and peak memory and CPU time read from the container's cgroup by
the `jarvis-run` wrapper in the scanner image. Where a number isn't
available (an image built before this was added, or cgroup v1) it shows as
`n/a`; it is never estimated.

## Baseline

The current version (before milestone M1 changes ranking or merging), from
the recorded output in `golden/`. Code cases only; the dependency cases
need a real run because the recording environment had no network.

| App | TP | FP | FN | TN | Precision | Recall | Duplicate rate |
|:--|--:|--:|--:|--:|--:|--:|--:|
| Python | 16 | 5 | 1 | 9 | 76.2% | 94.1% | 53.3% |
| JavaScript / TypeScript | 8 | 2 | 4 | 7 | 80.0% | 66.7% | 33.3% |
| Both | 24 | 7 | 5 | 16 | 77.4% | 82.8% | |

After merging (layer `issues`), on the same recorded output: Python's
duplicate rate drops from 53.3% to 22.2% and JavaScript's from 33.3% to 0%,
with every case outcome unchanged. The remaining Python duplicates are
different weakness families on the same case (for example Bandit maps
`eval` to CWE-78 rather than CWE-95), which the merge rule deliberately
does not paper over.

What the baseline says:
- **Python duplicates are high**: Semgrep and Bandit often flag the same
  line. Merging them (next M1 pull request) should cut the duplicate rate
  without changing recall.
- **JavaScript recall is the weak spot**: NoSQL injection, `jwt.decode`
  without verification, `Math.random` for codes and prototype pollution
  are all missed by the current rules.
- **False alarms are the safe look-alikes**: an allowlisted column, a
  constant shell command, a host allowlist. Telling those apart needs
  context, which is what milestone M4 is for.

## Dependency labels go stale

New advisories are published all the time, so a pinned version labeled
safe can become vulnerable. Each dependency case's note says when it was
labeled, and `expected.json` keeps a `changes` list. When a live run
flags a "safe" dependency, check the advisory before calling it a false
positive; if it's real, correct the label and record the change. (This
happened on the first live run: Flask 3.0.3 is affected by
CVE-2026-27205, published after the label was written.)

## Adding cases

1. Add a function to a fixture app. Keep real bugs and safe look-alikes in
   separate functions, with names that don't give the answer away, and no
   comments hinting at the label.
2. Add the case to that app's `expected.json`: `id`, `kind`, `path`,
   `lines` (one or more `[start, end]` ranges, including every place the
   issue would be reported), `anchors` (text that must appear in each
   range), `cwe`, `vulnerable`, `note`.
3. Label what the code *does*, not what any scanner says about it.
4. Re-record `golden/`: run `jarvis bench run --name rerecord`, then copy
   each app's `bench/out/rerecord/<app>/scans/` files into `golden/<app>/`.
   Update the baseline numbers in `tests/test_bench.py` in the same pull
   request, and say why they moved.
