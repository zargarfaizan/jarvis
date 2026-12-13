"""Files `jarvis init` writes to the user's config folder. Never overwrites."""

from __future__ import annotations

from pathlib import Path

ENGAGEMENTS_TEMPLATE = """\
# Explicit authorizations for Jarvis. One [[engagement]] block per target.
#
# You don't need anything here to:
#   - audit code in a local folder (`jarvis audit`), or
#   - scan a public GitHub repo whose security policy invites reports.
#
# You do need an engagement to:
#   - scan a GitHub repo that has no security policy, with written permission;
#   - run dynamic tests against your own app image in a local lab.
#
# Jarvis refuses expired engagements, and records every change to this file
# (old and new values) in its audit log.
#
# [[engagement]]
# id = "acme-bug-bounty"
# target = "github:acme/webapp"          # github:, image:, lab: or local:
# methods = ["static", "dependency"]     # static, dependency, dynamic
# expires = 2027-06-30
# reference = "https://example.com/acme/bug-bounty-policy"
# notes = "Static review only, per the program rules"
#
# [[engagement]]
# id = "my-app-lab"
# target = "image:myorg/myapp:latest"
# methods = ["dynamic"]
# expires = 2027-01-31
# reference = "My own application"
"""

CONFIG_FALLBACK = """\
# Jarvis settings. Defaults are the strict choices; see jarvis.example.toml
# in the repository for every option.
"""


def write_if_missing(path: Path, text: str) -> bool:
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return True
