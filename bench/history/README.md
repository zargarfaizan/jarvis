Saved `jarvis bench run` results, one file per run. Commit them: they are how
regressions are detected over time. Each file records the Jarvis commit, the
dataset (dev or holdout), whether caches were cold or warm, the scored layer,
overall and per-language and per-category metrics, and which cases were missed.
