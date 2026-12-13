Recorded scanner output for `bench/fixtures/javascript`, used by CI to test scoring without Docker.

Recorded 2026-12-12 by running the exact commands Jarvis sends to the scanner container, natively, with the same tool versions and the same filtered Semgrep rules (versions are in summary.json). Paths are rewritten to `/src` as in the container. The dependency audit could not reach osv.dev from the recording environment, so dependency cases are `not assessed` here; run `jarvis bench run` locally for those.
