import json

from ..finding import make_finding, mask
from ..sites import same_site
from .jwt_tools import find_jwts
from .patterns import find_pii, find_secrets

SENSITIVE_WORDS = ("token", "auth", "password", "passwd", "secret", "session", "jwt", "credential", "apikey", "api_key", "private")
PROFILE_WORDS = ("user", "profile", "account", "role", "permission", "me")


def entries(run):
    """Each storage key once: (origin, 'local'/'session', key, value)."""
    seen = {}
    for page in run["pages"]:
        for s in page["storage"]:
            for kind in ("local", "session"):
                for k, v in (s.get(kind) or {}).items():
                    seen[(s.get("origin"), kind, k)] = str(v)
    return [(origin, kind, k, v) for (origin, kind, k), v in seen.items()]


def sensitive_keys(run):
    findings = []
    for origin, kind, key, value in entries(run):
        # JWTs are reported by jwt.in_storage and known key formats by secrets.in_storage
        if find_jwts(value) or find_secrets(value):
            continue
        if any(w in key.lower() for w in SENSITIVE_WORDS) and len(value) >= 8:
            findings.append(make_finding(
                "storage.sensitive_keys", f"Sensitive value in {kind}Storage", "medium", "storage", url=origin,
                key=key, confidence="likely", cwe="CWE-922", evidence=f"{key} = {mask(value, 10)}",
                description="Any script on the page, including one injected by XSS or a hacked third party, can read browser storage.",
                fix="Keep session tokens in HttpOnly cookies, not localStorage/sessionStorage."))
    return findings


def stored_pii(run):
    findings = []
    for origin, kind, key, value in entries(run):
        for pii_kind, match in find_pii(value):
            findings.append(make_finding(
                "storage.pii", f"Personal data ({pii_kind}) in {kind}Storage", "low", "storage", url=origin,
                key=f"{key} {pii_kind}", confidence="likely", cwe="CWE-359", evidence=f"{key}: {mask(match, 4)}",
                description="localStorage stays on the device after logout and is readable by any script.",
                fix="Don't keep personal data in browser storage, or clear it on logout."))
    return findings


def large_objects(run):
    findings = []
    for origin, kind, key, value in entries(run):
        if len(value) < 500 or not any(w in key.lower() for w in PROFILE_WORDS):
            continue
        try:
            data = json.loads(value)
        except ValueError:
            continue
        if isinstance(data, dict):
            findings.append(make_finding(
                "storage.large_objects", f"User data cached in {kind}Storage", "info", "storage", url=origin,
                key=key, confidence="candidate", evidence=f"{key}: {len(value)} chars, fields {sorted(data)[:15]}",
                description="Cached user objects may hold roles the app trusts client-side, or private data that outlives the session.",
                fix="Cache only what the UI needs and never trust roles from storage."))
    return findings


def third_party_origins(run):
    origins = sorted({origin for origin, kind, key, value in entries(run) if origin and not same_site(origin, run["url"])})
    if not origins:
        return []
    return [make_finding(
        "storage.third_party_origins", f"{len(origins)} third-party frames use browser storage", "info", "storage",
        url=run["url"], evidence="\n".join(origins),
        description="Embedded third parties store data in the visitor's browser (usually tracking).",
        fix="Check these are expected.")]
