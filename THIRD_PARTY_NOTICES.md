# Third-party notices

Everything Jarvis uses, ships or downloads that it didn't write, with its
license and what that means for Jarvis. Any pull request that adds
third-party code, data, rules or benchmarks adds a row here first.

| Component | How it's used | License | Obligations and decision |
|:--|:--|:--|:--|
| Semgrep | Run as a separate tool inside the scanner image | LGPL-2.1 | Not linked into Jarvis; used unmodified |
| Semgrep community rules | Copied into the scanner image at build time | Semgrep Rules License v1.0 | May be used, not resold as a service; noted in README |
| Bandit | Separate tool in the scanner image | Apache-2.0 | Used unmodified |
| Flawfinder | Separate tool in the scanner image | GPL-2.0-or-later | Not linked into Jarvis; used unmodified |
| osv-scanner | Separate binary in the scanner image | Apache-2.0 | Used unmodified |
| gitleaks and its default rules (`config/gitleaks.toml`) | Separate binary and config downloaded into the scanner image at build time, pinned by SHA-256 | MIT | Used unmodified; Jarvis's wrapper config only extends it |
| OSV vulnerability data | Queried at scan time, not stored in the repo | Varies by source (for example GitHub advisories are CC-BY-4.0) | Link each advisory to its osv.dev page (done in every issue); check a source's terms before storing its data |
| OWASP BenchmarkPython | Benchmark test data, downloaded at run time by `jarvis bench external` and pinned to a commit; never copied into this repository | GPL-3.0 | Not distributed with Jarvis and not linked; used only as input to scanners |
| OWASP ZAP (`ghcr.io/zaproxy/zaproxy`, pinned version tag) | Container image pulled by `jarvis lab run`; never bundled | Apache-2.0 | Used unmodified |
| Flask (in `labs/flask-lab`) | Installed inside the lab image only | BSD-3-Clause | Used unmodified |
| pydantic | Python dependency | MIT | Keep license notice when redistributing |
| CWE (MITRE) | CWE ids and links in `jarvis/cwe.py`; guidance text is Jarvis's own | CWE Terms of Use (free use with attribution) | Attribution in `jarvis/cwe.py` |
| Strix, ARTEX | Studied for design principles only (see COMPETITIVE_ANALYSIS.md) | Apache-2.0, AGPL-3.0 | No code, prompts or configuration copied. ARTEX code must not be copied (AGPL). |
