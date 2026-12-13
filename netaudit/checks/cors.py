from ..finding import make_finding
from ..loader import all_records
from ..sites import same_site

AUTH_HEADERS = ("authorization", "set-cookie", "x-auth-token", "x-csrf-token", "x-api-key")


def cors_records(run):
    """(page, record, acao, credentials, request origin) for responses with CORS headers."""
    for page, rec in all_records(run):
        headers = rec["response_headers"] or {}
        acao = headers.get("access-control-allow-origin")
        if acao is None:
            continue
        credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
        origin = (rec["request_headers"] or {}).get("origin", "")
        yield page, rec, acao.strip(), credentials, origin, headers


def reflected_origin(run):
    findings = []
    for page, rec, acao, credentials, origin, headers in cors_records(run):
        if not origin or acao != origin or acao == "*":
            continue
        # The page's own site asking is normal; another site being trusted is not
        if same_site(origin, rec["url"]):
            continue
        findings.append(make_finding(
            "cors.reflected_origin", "CORS trusts another site" + (" with credentials" if credentials else ""),
            "high" if credentials else "low", "cors", url=rec["url"], key=origin, confidence="likely", cwe="CWE-942",
            evidence=f"origin: {origin} -> access-control-allow-origin: {acao}, allow-credentials: {credentials}",
            description="That site can read this response from a visitor's browser" + (", using their cookies." if credentials else ".") +
                        " If the server copies any Origin it gets, every site can. Test by sending Origin: https://evil.example.",
            fix="Only allow a fixed list of trusted origins."))
    return findings


def wildcard_credentials(run):
    findings = []
    for page, rec, acao, credentials, origin, headers in cors_records(run):
        if acao == "*" and credentials:
            findings.append(make_finding(
                "cors.wildcard_credentials", "CORS * together with credentials", "medium", "cors", url=rec["url"],
                cwe="CWE-942", evidence="access-control-allow-origin: *, allow-credentials: true",
                description="Browsers refuse this combination, but it shows the server wants to share with everyone. Check if it reflects the Origin instead.",
                fix="Pick specific origins, or drop credentials."))
    return findings


def null_origin(run):
    findings = []
    for page, rec, acao, credentials, origin, headers in cors_records(run):
        if acao.lower() == "null":
            findings.append(make_finding(
                "cors.null_origin", "CORS allows the null origin", "medium", "cors", url=rec["url"],
                cwe="CWE-942", evidence=f"access-control-allow-origin: null, credentials: {credentials}",
                description="Sandboxed iframes and local files send Origin: null, so any site can get it.",
                fix="Never allow null."))
    return findings


def wildcard_sensitive(run):
    findings = []
    for page, rec, acao, credentials, origin, headers in cors_records(run):
        if acao != "*" or not same_site(rec["url"], run["url"]):
            continue
        content_type = headers.get("content-type", "")
        if "json" in content_type or "set-cookie" in headers:
            findings.append(make_finding(
                "cors.wildcard_sensitive", "API readable by every site (CORS *)", "low", "cors", url=rec["url"],
                confidence="candidate", cwe="CWE-942", evidence=f"access-control-allow-origin: * on {content_type}",
                description="Fine for public data. If this API returns anything private (for example based on IP or intranet access), any site can read it.",
                fix="Only use * on truly public endpoints."))
    return findings


def http_origin_trusted(run):
    findings = []
    for page, rec, acao, credentials, origin, headers in cors_records(run):
        if acao.startswith("http://") and rec["url"].startswith("https://"):
            findings.append(make_finding(
                "cors.http_origin_trusted", "HTTPS API trusts an HTTP origin", "medium", "cors", url=rec["url"],
                key=acao, cwe="CWE-942", evidence=f"access-control-allow-origin: {acao}",
                description="A network attacker can inject script into the http:// site and use it to read this API.",
                fix="Only trust https:// origins."))
    return findings


def broad_methods_headers(run):
    findings = []
    for page, rec, acao, credentials, origin, headers in cors_records(run):
        methods = headers.get("access-control-allow-methods", "")
        allowed = headers.get("access-control-allow-headers", "")
        if "*" in methods or "*" in allowed:
            findings.append(make_finding(
                "cors.broad_methods_headers", "CORS allows any method or header", "info", "cors", url=rec["url"],
                evidence=f"allow-methods: {methods or '-'}; allow-headers: {allowed or '-'}",
                description="Every method and header is allowed for cross-site calls, more than most APIs need.",
                fix="List only the methods and headers the API uses."))
    return findings


def vary_missing(run):
    findings = []
    for page, rec, acao, credentials, origin, headers in cors_records(run):
        if acao in ("*", "null"):
            continue
        if "origin" not in headers.get("vary", "").lower():
            findings.append(make_finding(
                "cors.vary_missing", "Per-origin CORS without Vary: Origin", "low", "cors", url=rec["url"],
                cwe="CWE-524", evidence=f"access-control-allow-origin: {acao}; vary: {headers.get('vary', '(none)')}",
                description="A cache can store the answer for one origin and give it to another, breaking CORS or the site.",
                fix="Send Vary: Origin when the allowed origin depends on the request."))
    return findings


def expose_sensitive(run):
    findings = []
    for page, rec, acao, credentials, origin, headers in cors_records(run):
        exposed = headers.get("access-control-expose-headers", "").lower()
        hits = [h for h in AUTH_HEADERS if h in exposed]
        if hits or "*" in exposed:
            findings.append(make_finding(
                "cors.expose_sensitive", "CORS exposes auth headers to other sites", "low", "cors", url=rec["url"],
                evidence=f"access-control-expose-headers: {exposed}",
                description="Allowed origins can read these headers, which may include tokens.",
                fix="Only expose headers other sites need."))
    return findings
