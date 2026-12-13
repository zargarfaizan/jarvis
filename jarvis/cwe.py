"""Weakness families and reference guidance, keyed by CWE.

Families group CWEs that describe the same kind of flaw, following the CWE
hierarchy (a child and its parent land in the same family). Jarvis uses
them to decide when two scanner hits on the same lines are one issue.

The impact, remediation and regression-test text is Jarvis's own short
guidance, not text copied from MITRE. Each family links to the CWE entries
it is based on. CWE is maintained by MITRE; see https://cwe.mitre.org.
Version of this table: bump it when the text or grouping changes, so
cached results can be invalidated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

VERSION = "2026-12-13"

# CWEs that describe a broad class rather than a specific flaw. A scanner
# using one of these on the exact same line as a specific CWE is describing
# the same thing less precisely.
GENERIC = {"CWE-20", "CWE-74", "CWE-693", "CWE-707", "CWE-710", "CWE-664",
           "CWE-284", "CWE-1035"}


@dataclass(frozen=True)
class Family:
    key: str
    title: str
    cwes: tuple[str, ...]
    impact: str
    remediation: str
    regression_test: str
    references: tuple[str, ...] = field(default=())


def _ref(*ids: str) -> tuple[str, ...]:
    return tuple(f"https://cwe.mitre.org/data/definitions/{i.split('-')[1]}.html"
                 for i in ids)


FAMILIES = [
    Family("sql-injection", "SQL injection", ("CWE-89", "CWE-564"),
           "An attacker who controls part of the query can read, change or "
           "delete data, and sometimes run commands on the database server.",
           "Pass values as query parameters (placeholders) instead of building "
           "the SQL string. If an identifier such as a column name must vary, "
           "pick it from a fixed allowlist.",
           "Call the code with a value like `' OR '1'='1` and assert it "
           "matches nothing (or raises), and that a normal value still works.",
           _ref("CWE-89")),
    Family("nosql-injection", "NoSQL injection", ("CWE-943",),
           "Query operators smuggled in through input (such as `{\"$ne\": null}`) "
           "can bypass login checks or expose other users' records.",
           "Coerce each input to the expected type (for example `String(x)`) "
           "before it reaches the query, or validate it against a schema.",
           "Send an object like `{\"$ne\": null}` where a string is expected and "
           "assert the request is rejected or matches nothing.",
           _ref("CWE-943")),
    Family("command-injection", "OS command injection", ("CWE-77", "CWE-78", "CWE-88"),
           "Input that reaches a shell can run arbitrary commands with the "
           "application's privileges.",
           "Call the program with an argument list and no shell (`shell=False`, "
           "`execFile`), and validate inputs that become arguments.",
           "Pass a value like `x; touch /tmp/pwned` and assert no file is "
           "created and the command fails safely.",
           _ref("CWE-78")),
    Family("code-injection", "Code or template injection",
           ("CWE-94", "CWE-95", "CWE-96", "CWE-1336", "CWE-917"),
           "Input evaluated as code or as a template can run arbitrary code "
           "inside the application.",
           "Don't evaluate input. Parse data with a data-only parser (JSON, "
           "`ast.literal_eval`), and pass input to templates as variables, never "
           "as part of the template text.",
           "Pass `{{7*7}}` or `__import__('os')` and assert it is treated as "
           "plain text (no `49`, no import).",
           _ref("CWE-94", "CWE-1336")),
    Family("xss", "Cross-site scripting", ("CWE-79", "CWE-80", "CWE-83", "CWE-116"),
           "Script injected into a page runs in other users' browsers and can "
           "steal sessions or act on their behalf.",
           "Escape output for its context, ideally by rendering through an "
           "auto-escaping template engine; avoid building HTML by concatenation.",
           "Render with `<script>alert(1)</script>` as input and assert the "
           "response contains the escaped form, not the tag.",
           _ref("CWE-79")),
    Family("path-traversal", "Path traversal", ("CWE-22", "CWE-23", "CWE-35",
                                                "CWE-36", "CWE-73"),
           "Paths like `../../etc/passwd` can read or overwrite files outside "
           "the intended folder.",
           "Resolve the final path and check it stays inside the allowed root "
           "(or use the framework's root-restricted file sending).",
           "Request `../../etc/passwd` (and an encoded variant) and assert a "
           "4xx or error, never the file.",
           _ref("CWE-22")),
    Family("deserialization", "Unsafe deserialization", ("CWE-502",),
           "Deserializing attacker-controlled data with a code-capable format "
           "(pickle, full YAML) can run arbitrary code.",
           "Use a data-only format (JSON) or a safe loader (`yaml.safe_load`); "
           "never unpickle data that crosses a trust boundary.",
           "Feed a payload that would construct an object or call a function and "
           "assert it is rejected.",
           _ref("CWE-502")),
    Family("ssrf", "Server-side request forgery", ("CWE-918",),
           "The server can be made to call internal services or cloud metadata "
           "endpoints on the attacker's behalf.",
           "Allow only known destinations (host allowlist), block internal "
           "address ranges, and set a timeout.",
           "Request `http://169.254.169.254/` and `http://localhost/` and assert "
           "both are refused.",
           _ref("CWE-918")),
    Family("open-redirect", "Open redirect", ("CWE-601",),
           "Links on your domain can send users to a phishing site.",
           "Redirect only to relative paths or to an allowlist of hosts.",
           "Pass `https://evil.example` and `//evil.example` as the target and "
           "assert the redirect stays on your site.",
           _ref("CWE-601")),
    Family("weak-hash", "Weak or unsuitable hashing", ("CWE-327", "CWE-328",
                                                       "CWE-916", "CWE-759",
                                                       "CWE-760"),
           "Fast or broken hashes let attackers crack stored passwords or forge "
           "integrity checks.",
           "Use a password hashing function (argon2, scrypt, bcrypt) for "
           "passwords and SHA-256 or better elsewhere; mark non-security uses "
           "with `usedforsecurity=False`.",
           "Assert stored password hashes use the chosen algorithm and that two "
           "hashes of the same password differ (salted).",
           _ref("CWE-327", "CWE-916")),
    Family("weak-random", "Predictable randomness", ("CWE-330", "CWE-331", "CWE-338"),
           "Tokens or codes from a non-cryptographic generator can be predicted "
           "and reused to take over accounts.",
           "Use a cryptographic generator (`secrets`, `crypto.randomBytes`) for "
           "anything security-related.",
           "Assert tokens come from the secure generator (for example by "
           "patching it in the test) and have the expected length.",
           _ref("CWE-330", "CWE-338")),
    Family("tls-verification", "Disabled certificate validation",
           ("CWE-295", "CWE-297"),
           "Without certificate checks, anyone on the network path can read or "
           "change the traffic.",
           "Leave verification on; if a private CA is needed, point the client "
           "at that CA bundle instead of disabling checks.",
           "Point the client at a server with a self-signed certificate and "
           "assert the request fails.",
           _ref("CWE-295")),
    Family("hardcoded-secret", "Hardcoded credential", ("CWE-259", "CWE-321",
                                                         "CWE-547", "CWE-798"),
           "Anyone with the code (or a leaked copy) gets the credential, and "
           "rotating it means a code change.",
           "Load the secret from the environment or a secret manager, and "
           "rotate the exposed value.",
           "Add a check (or secret scan in CI) that fails if a credential "
           "pattern appears in the source.",
           _ref("CWE-798")),
    Family("debug-exposure", "Debug mode in production", ("CWE-489", "CWE-215",
                                                          "CWE-11"),
           "Debug servers expose stack traces and sometimes an interactive "
           "console that runs code.",
           "Turn debug off outside development, controlled by configuration.",
           "Assert the production config has debug disabled.",
           _ref("CWE-489")),
    Family("network-exposure", "Service exposed on all interfaces",
           ("CWE-605", "CWE-668", "CWE-1327"),
           "Binding to every interface can expose an internal service to the "
           "network.",
           "Bind to `127.0.0.1` or a configured interface unless the service "
           "is meant to be public.",
           "Assert the default bind address is local.",
           _ref("CWE-668", "CWE-1327")),
    Family("csrf", "Cross-site request forgery", ("CWE-352",),
           "Other sites can make a logged-in user's browser perform actions.",
           "Use CSRF tokens or SameSite cookies on state-changing requests.",
           "Send a state-changing request without the token and assert it is "
           "rejected.",
           _ref("CWE-352")),
    Family("insecure-temp-file", "Insecure temporary file", ("CWE-377", "CWE-379"),
           "A predictable temp path can be pre-created or swapped by another "
           "local user.",
           "Use `tempfile.mkstemp()` or `NamedTemporaryFile()`, which create the "
           "file atomically.",
           "Assert the code creates its temp file through the safe API.",
           _ref("CWE-377")),
    Family("regex-dos", "Regular expression injection or ReDoS", ("CWE-1333",
                                                                   "CWE-625"),
           "A crafted pattern or input can make matching take exponential time "
           "and stall the server.",
           "Escape user input before building a pattern, cap its length, or "
           "avoid dynamic patterns.",
           "Search with `(a+)+$` followed by a long run of `a` and assert it "
           "returns quickly.",
           _ref("CWE-1333")),
    Family("resource-exhaustion", "Missing limits", ("CWE-400", "CWE-770"),
           "Requests without limits or timeouts can hang workers or exhaust "
           "memory.",
           "Set timeouts and size limits on outbound calls, uploads and queues.",
           "Point the call at a server that never responds and assert it times "
           "out.",
           _ref("CWE-400", "CWE-770")),
    Family("xxe", "XML external entities", ("CWE-611", "CWE-776"),
           "XML parsers that resolve entities can leak files or be driven into "
           "huge expansions.",
           "Use a hardened parser (defusedxml) or disable entity resolution.",
           "Parse a document with an external entity and assert it is refused.",
           _ref("CWE-611")),
    Family("prototype-pollution", "Prototype pollution", ("CWE-1321",),
           "Keys like `__proto__` in input can change behaviour of every object "
           "in the process.",
           "Skip `__proto__`, `constructor` and `prototype` keys when merging, "
           "or merge into objects created with `Object.create(null)`.",
           "Merge `{\"__proto__\": {\"polluted\": true}}` and assert `({}).polluted` "
           "is undefined.",
           _ref("CWE-1321")),
    Family("jwt-verification", "Unverified token", ("CWE-347", "CWE-345"),
           "Reading token claims without checking the signature lets anyone "
           "forge an identity.",
           "Verify the signature with a pinned algorithm before trusting claims.",
           "Send a token with a modified payload and assert it is rejected.",
           _ref("CWE-347")),
    Family("ldap-injection", "LDAP injection", ("CWE-90",),
           "Input in an LDAP filter can widen the search or bypass a login "
           "check that uses the directory.",
           "Escape input for LDAP filters (or use the library's filter "
           "builder) and validate it against the expected format.",
           "Search with `*)(uid=*))(|(uid=*` as the name and assert it matches "
           "no more than the intended entry.",
           _ref("CWE-90")),
    Family("xpath-injection", "XPath injection", ("CWE-643",),
           "Input in an XPath expression can read nodes the query wasn't meant "
           "to reach.",
           "Use parameterized XPath (variables) or strictly validate input "
           "before building the expression.",
           "Query with `' or '1'='1` and assert no extra nodes are returned.",
           _ref("CWE-643")),
    Family("trust-boundary", "Trust boundary violation", ("CWE-501",),
           "Untrusted input stored alongside trusted data (for example in the "
           "session) can later be relied on as if it were checked.",
           "Validate input before storing it in trusted state, and keep "
           "unvalidated values separate.",
           "Store a crafted value through the request path and assert it is "
           "rejected or kept out of trusted state.",
           _ref("CWE-501")),
    Family("insecure-cookie", "Insecure cookie", ("CWE-614", "CWE-1004"),
           "Cookies without Secure or HttpOnly can be sent over plain HTTP or "
           "read by scripts, exposing sessions.",
           "Set Secure, HttpOnly and SameSite on cookies that carry anything "
           "sensitive.",
           "Assert the response's Set-Cookie header includes Secure, HttpOnly "
           "and SameSite.",
           _ref("CWE-614", "CWE-1004")),
    Family("missing-auth", "Missing authentication or authorization",
           ("CWE-285", "CWE-306", "CWE-862", "CWE-863", "CWE-639"),
           "Users can reach data or actions they shouldn't.",
           "Check authentication and ownership on every request to the resource.",
           "Call the endpoint as another user (and anonymously) and assert 401 "
           "or 403.",
           _ref("CWE-862", "CWE-863")),
]

_BY_CWE = {c: f for f in FAMILIES for c in f.cwes}

DEPENDENCY = Family(
    "vulnerable-dependency", "Vulnerable dependency", ("CWE-1395",),
    "A package in use has a published vulnerability; impact depends on "
    "whether the vulnerable code path is used.",
    "Upgrade to a fixed version (see the upgrade advice), then run the tests.",
    "Add a dependency audit to CI so the vulnerable version can't come back.",
    _ref("CWE-1395"))

UNKNOWN = Family(
    "other", "Other weakness", (),
    "Depends on the weakness; review the scanner's message and references.",
    "Follow the guidance linked in the references; if none applies, review "
    "how untrusted input reaches this code.",
    "Add a test that drives untrusted input to this code and asserts the "
    "safe behaviour.")


def normalize(value) -> str | None:
    """Accept 89, '89', 'CWE-89', 'CWE-89: Improper ...' -> 'CWE-89'."""
    if value is None:
        return None
    m = re.search(r"(?:CWE-)?(\d{1,5})", str(value), re.I)
    return f"CWE-{int(m.group(1))}" if m else None


def family_of(cwe: str | None) -> Family:
    return _BY_CWE.get(cwe or "", UNKNOWN)


def is_generic(cwe: str | None) -> bool:
    return cwe in GENERIC


def link(cwe: str) -> str:
    return f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[1]}.html"
