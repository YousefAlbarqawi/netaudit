import base64
from urllib.parse import urlparse, parse_qsl

from ..finding import make_finding, mask
from ..loader import all_records, text_bodies
from ..sites import same_site
from .jwt_tools import find_jwts
from .patterns import find_secrets

TOKEN_PARAMS = ("token", "access_token", "id_token", "refresh_token", "api_key", "apikey", "key", "secret",
                "password", "passwd", "pwd", "auth", "session", "sessionid", "sig", "signature", "code")
FIX = "Remove the secret from client-side code and responses, and rotate (replace) it since it's already exposed."


def secret_findings(check_id, where, text, url, severity_cap=None):
    """Turn every secret in `text` into a finding. `where` says where it was."""
    findings = []
    for name, value, severity, confidence in find_secrets(text):
        if severity_cap == "medium" and severity in ("critical", "high"):
            severity = "medium"
        findings.append(make_finding(
            check_id, f"{name} {where}", severity, "secrets", url=url, key=f"{name} {mask(value)}",
            confidence=confidence, cwe="CWE-798", evidence=mask(value, 10),
            description=f"Something that looks like a {name} was found {where}. Anyone who visits the site can read it.",
            fix=FIX))
    return findings


def in_body(run):
    findings = []
    for page, rec, text in text_bodies(run):
        url = rec["url"] if rec else page["final_url"]
        findings += secret_findings("secrets.in_body", "in a response", text, url)
    return findings


def in_storage(run):
    findings = []
    for page in run["pages"]:
        for s in page["storage"]:
            for kind in ("local", "session"):
                for k, v in (s.get(kind) or {}).items():
                    if find_jwts(str(v)):
                        continue  # jwt.in_storage reports tokens
                    findings += secret_findings("secrets.in_storage", f"in {kind}Storage ({k})", f"{k}={v!r}", s.get("origin"))
    return findings


def in_url(run):
    findings = []
    for page, rec in all_records(run):
        parsed = urlparse(rec["url"])
        if not parsed.query and not parsed.fragment:
            continue
        for name, value in parse_qsl(parsed.query + "&" + parsed.fragment):
            if name.lower() in TOKEN_PARAMS and len(value) >= 8:
                findings.append(make_finding(
                    "secrets.in_url", f"Secret-looking parameter '{name}' in a URL", "medium", "secrets",
                    url=f"{parsed.scheme}://{parsed.netloc}{parsed.path}", key=name, cwe="CWE-598",
                    confidence="likely", evidence=f"{name}={mask(value)}",
                    description="URLs are stored in server logs, proxies and browser history, and sent to other sites in Referer.",
                    fix="Send secrets in headers or the request body, never the URL."))
        findings += secret_findings("secrets.in_url", "in a URL", rec["url"], rec["url"].split("?")[0])
    return findings


def in_request_headers(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["request_headers"] or {}
        if same_site(rec["url"], run["url"]):
            continue
        # Keys we send to other sites are visible to every visitor
        for name, value in headers.items():
            if any(w in name for w in ("key", "token", "secret", "authorization")) and len(value) >= 12:
                findings.append(make_finding(
                    "secrets.in_request_headers", f"Credential sent to a third party in '{name}'", "low", "secrets",
                    url=rec["url"], key=f"{rec['host']} {name}", confidence="candidate", cwe="CWE-200",
                    evidence=f"{name}: {mask(value)} -> {rec['host']}",
                    description="The browser sends this key, so every visitor can copy it. Fine for public keys that are locked to your domain, bad for private ones.",
                    fix="Check the key is meant to be public and is restricted (by domain, by scope)."))
    return findings


def basic_auth_http(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["request_headers"] or {}
        auth = headers.get("authorization", "")
        if auth.lower().startswith("basic ") and rec["url"].startswith("http://"):
            findings.append(make_finding(
                "secrets.basic_auth_http", "Password sent over HTTP (Basic auth)", "high", "secrets",
                url=rec["url"], cwe="CWE-319", evidence=f"authorization: Basic {mask(auth[6:])}",
                description="Basic auth is just base64 of user:password, readable by anyone on the network.",
                fix="Only use Basic auth over HTTPS."))
    return findings


def in_post_data(run):
    findings = []
    for page, rec in all_records(run):
        body = rec.get("post_data") or ""
        if not body:
            continue
        third_party = not same_site(rec["url"], run["url"])
        if third_party and any(w in body.lower() for w in ("password", "passwd")):
            findings.append(make_finding(
                "secrets.in_post_data", "Password sent to another site", "high", "secrets", url=rec["url"],
                key=rec["host"], confidence="likely", cwe="CWE-200", evidence=f"POST to {rec['host']} contains 'password'",
                description="A third party (analytics, chat widget, session recorder) receives the user's password.",
                fix="Find which script sends it and stop it reading form fields."))
        findings += secret_findings("secrets.in_post_data", "in a request body", body, rec["url"])
    return findings


def in_websocket(run):
    findings = []
    for page in run["pages"]:
        for ws in page["websockets"]:
            for frame in ws.get("frames") or []:
                data = frame.get("data") or ""
                if frame.get("type") == "binary":
                    try:
                        data = base64.b64decode(data).decode("utf-8", errors="ignore")
                    except Exception:
                        continue
                findings += secret_findings("secrets.in_websocket", f"in a WebSocket message ({frame.get('direction')})", data, ws["url"])
    return findings


def in_console(run):
    findings = []
    for page in run["pages"]:
        for entry in page["console"]:
            text = (entry.get("text") or "") + "\n" + (entry.get("stack") or "")
            findings += secret_findings("secrets.in_console", "in the browser console", text, page["final_url"], severity_cap="medium")
    return findings


def in_referer(run):
    """Requests to other sites whose Referer carries a token from our URL."""
    findings = []
    for page, rec in all_records(run):
        if same_site(rec["url"], run["url"]):
            continue
        referer = (rec["request_headers"] or {}).get("referer", "")
        for name, value in parse_qsl(urlparse(referer).query):
            if name.lower() in TOKEN_PARAMS and len(value) >= 8:
                findings.append(make_finding(
                    "secrets.in_referer", "Token leaked to another site through Referer", "medium", "secrets",
                    url=referer.split("?")[0], key=f"{rec['host']} {name}", cwe="CWE-598",
                    evidence=f"{rec['host']} received referer with {name}={mask(value)}",
                    description="The page URL holds a token and the browser sends that URL to third parties.",
                    fix="Move the token out of the URL, and set Referrer-Policy: strict-origin-when-cross-origin."))
    return findings
