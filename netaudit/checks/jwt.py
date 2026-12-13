from ..finding import make_finding, mask
from ..loader import all_records, read_body
from .jwt_tools import find_jwts, decode_jwt

SENSITIVE_CLAIMS = ("email", "password", "pass", "role", "roles", "admin", "is_admin", "permissions", "scope", "phone", "address", "ssn")


def collect_tokens(run):
    """Every JWT in the run once: {token: (list of places, first url)}.
    The same token in a cookie and a header is one token, seen in two places."""
    found = {}

    def add(text, where, url):
        for token in find_jwts(text):
            if not decode_jwt(token):
                continue
            places, first_url = found.setdefault(token, ([], url))
            if where not in places:
                places.append(where)

    for page in run["pages"]:
        for c in page["cookies"]:
            if isinstance(c, dict):
                add(c.get("value", ""), f"cookie {c.get('name')}", page["final_url"])
        for s in page["storage"]:
            for kind in ("local", "session"):
                for k, v in (s.get(kind) or {}).items():
                    add(str(v), f"{kind}Storage {k}", s.get("origin"))
        for ws in page["websockets"]:
            for frame in ws.get("frames") or []:
                add(frame.get("data", ""), "websocket", ws["url"])

    for page, rec in all_records(run):
        add(rec["url"], "url", rec["url"])
        for name, value in (rec["request_headers"] or {}).items():
            add(value, f"request header {name}", rec["url"])
        add(rec.get("post_data") or "", "request body", rec["url"])
        if rec["resource_type"] in ("xhr", "fetch"):
            add(read_body(page, rec) or "", "response body", rec["url"])
    return found


def tokens_with_claims(run):
    """(token, places, url, header, payload) for each token. Collected once per run."""
    if "_jwts" not in run:
        run["_jwts"] = collect_tokens(run)
    for token, (places, url) in run["_jwts"].items():
        header, payload = decode_jwt(token)
        yield token, places, url, header, payload


def seen_in(places):
    return "seen in " + ", ".join(places)


def alg_none(run):
    findings = []
    for token, places, url, header, payload in tokens_with_claims(run):
        if str(header.get("alg", "")).lower() == "none":
            findings.append(make_finding(
                "jwt.alg_none", "JWT with alg: none (unsigned)", "high", "jwt", url=url, key=mask(token, 20),
                cwe="CWE-347", evidence=f"header {header}; {seen_in(places)}",
                description="The token has no signature. If the server accepts it, anyone can write their own token and log in as anyone.",
                fix="Always sign tokens and reject alg none on the server."))
    return findings


def weak_alg(run):
    findings = []
    for token, places, url, header, payload in tokens_with_claims(run):
        if str(header.get("alg", "")).upper().startswith("HS"):
            findings.append(make_finding(
                "jwt.weak_alg", "JWT signed with a shared secret (HS*)", "info", "jwt", url=url, key=mask(token, 20),
                confidence="candidate", cwe="CWE-326", evidence=f"alg {header.get('alg')}; {seen_in(places)}",
                description="HMAC tokens can be cracked offline if the secret is short or a default. Worth testing with a wordlist.",
                fix="Use a long random secret, or switch to RS256/ES256."))
    return findings


def no_exp(run):
    findings = []
    for token, places, url, header, payload in tokens_with_claims(run):
        if "exp" not in payload:
            findings.append(make_finding(
                "jwt.no_exp", "JWT never expires", "low", "jwt", url=url, key=mask(token, 20), cwe="CWE-613",
                evidence=f"claims {sorted(payload)}; {seen_in(places)}",
                description="A stolen token works forever.",
                fix="Add an exp claim and keep access tokens short-lived."))
    return findings


def long_exp(run):
    findings = []
    for token, places, url, header, payload in tokens_with_claims(run):
        exp, iat = payload.get("exp"), payload.get("iat")
        if isinstance(exp, (int, float)) and isinstance(iat, (int, float)) and exp - iat > 86400:
            findings.append(make_finding(
                "jwt.long_exp", "JWT lives longer than a day", "low", "jwt", url=url, key=mask(token, 20), cwe="CWE-613",
                evidence=f"valid for {int((exp - iat) / 3600)} hours; {seen_in(places)}",
                description="A stolen token stays useful for a long time.",
                fix="Keep access tokens short (minutes) and use refresh tokens."))
    return findings


def expired_accepted(run):
    """A request carried an expired JWT and the server still said 2xx."""
    findings = []
    for page, rec in all_records(run):
        if not rec["status"] or not 200 <= rec["status"] < 300:
            continue
        auth = (rec["request_headers"] or {}).get("authorization", "")
        for token in find_jwts(auth):
            decoded = decode_jwt(token)
            if not decoded or not rec.get("start"):
                continue
            exp = decoded[1].get("exp")
            if isinstance(exp, (int, float)) and exp < rec["start"]:
                findings.append(make_finding(
                    "jwt.expired_accepted", "Server accepted an expired JWT", "medium", "jwt",
                    url=rec["url"], confidence="likely", cwe="CWE-613",
                    evidence=f"exp {int(exp)} < request time {int(rec['start'])}, status {rec['status']}",
                    description="The server doesn't seem to check exp, so old or stolen tokens keep working.",
                    fix="Reject tokens whose exp is in the past."))
    return findings


def sensitive_claims(run):
    findings = []
    for token, places, url, header, payload in tokens_with_claims(run):
        hits = [k for k in payload if k.lower() in SENSITIVE_CLAIMS]
        if hits:
            severity = "medium" if any("pass" in k.lower() for k in hits) else "low"
            findings.append(make_finding(
                "jwt.sensitive_claims", "JWT carries personal or permission data", severity, "jwt",
                url=url, key=mask(token, 20), cwe="CWE-200", evidence=f"claims {hits}; {seen_in(places)}",
                description="JWT payloads are only base64, anyone holding the token can read them.",
                fix="Put only an id in the token and look up the rest on the server."))
    return findings


def in_storage(run):
    findings = []
    for token, places, url, header, payload in tokens_with_claims(run):
        stored = [p for p in places if "Storage" in p]
        if stored:
            findings.append(make_finding(
                "jwt.in_storage", "JWT kept in browser storage", "medium", "jwt", url=url, key=mask(token, 20),
                cwe="CWE-922", evidence=f"{', '.join(stored)}: {mask(token, 20)}",
                description="Any XSS bug can read localStorage/sessionStorage and steal the token.",
                fix="Keep tokens in an HttpOnly, Secure, SameSite cookie."))
    return findings


def in_url(run):
    findings = []
    for token, places, url, header, payload in tokens_with_claims(run):
        if "url" in places:
            findings.append(make_finding(
                "jwt.in_url", "JWT in a URL", "medium", "jwt", url=url.split("?")[0], cwe="CWE-598",
                evidence=mask(token, 20),
                description="URLs are saved in logs, history and sent in Referer headers.",
                fix="Send tokens in a header or cookie."))
    return findings


def kid_jku(run):
    findings = []
    for token, places, url, header, payload in tokens_with_claims(run):
        for name in ("jku", "x5u", "jwk"):
            if name in header:
                findings.append(make_finding(
                    "jwt.kid_jku", f"JWT header has {name}", "info", "jwt", url=url, key=f"{mask(token, 20)} {name}",
                    confidence="candidate", cwe="CWE-347", evidence=f"{name}: {str(header[name])[:100]}",
                    description="If the server fetches the key from this header, an attacker can point it at their own key.",
                    fix="Ignore key URLs in tokens; use a fixed key list on the server."))
        kid = str(header.get("kid", ""))
        if any(ch in kid for ch in "/\\'\".;"):
            findings.append(make_finding(
                "jwt.kid_jku", "JWT kid looks like a path or query", "info", "jwt", url=url, key=f"{mask(token, 20)} kid",
                confidence="candidate", evidence=f"kid: {kid[:100]}",
                description="A kid used in a file path or SQL query can be injected (path traversal, SQLi).",
                fix="Treat kid as a lookup key in a fixed list only."))
    return findings
