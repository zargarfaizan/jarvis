"""CI check: read Jarvis's audit log after two scans and verify isolation.

1. Every container start was preceded by an allow decision for its target.
2. No container that had network access mounted source code at /src:
   networked dependency audits only see the lockfile-only folder.
3. The second scan reused the cached vulnerability database with no
   network at all.

Exits non-zero with a reason on any violation.
"""

import json
import sys
from pathlib import Path

log_path = Path(sys.argv[1])
entries = [json.loads(line) for line in log_path.read_text().splitlines() if line.strip()]
containers = [e for e in entries if e["event"] == "container"]
if not containers:
    sys.exit("no container entries in the audit log")

allowed = set()
problems = []
for e in entries:
    if e["event"] == "authorization" and e["allowed"]:
        allowed.add((e["target"], e["method"]))
    if e["event"] == "container":
        method = e["method"]
        # an offline dependency audit runs under the static network policy
        if (e["target"], method) not in allowed and (e["target"], "dependency") not in allowed:
            problems.append(f"container without a prior allow decision: {e['target']} {method}")
        cmd = e["command"]
        src = next(cmd[i + 1] for i, a in enumerate(cmd) if a == "-v" and cmd[i + 1].endswith(":/src:ro"))
        if e["network"] != "none" and ".dependency-files" not in src:
            problems.append(f"networked container mounted source: {src}")

osv = [e for e in containers if any("osv-scanner" in a for a in e["command"])]
if len(osv) < 2:
    problems.append(f"expected at least 2 dependency audits, found {len(osv)}")
elif osv[-1]["network"] != "none":
    problems.append("second dependency audit had network; cached database not used")

print(f"{len(entries)} audit entries, {len(containers)} containers, "
      f"{len(osv)} dependency audits; networks: {[e['network'] for e in osv]}")
if problems:
    sys.exit("isolation check failed:\n  " + "\n  ".join(problems))
print("isolation check passed")
