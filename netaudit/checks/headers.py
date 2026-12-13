from ..finding import make_finding
from ..loader import main_document

# Headers every HTML page should send.
# name: (severity, title, why it matters, how to fix, cwe)
REQUIRED_HEADERS = {
    "content-security-policy": (
        "medium", "No Content-Security-Policy",
        "Without a CSP, any XSS bug can load and run scripts from anywhere.",
        "Send a Content-Security-Policy header, starting with default-src 'self'.",
        "CWE-693"),
    "strict-transport-security": (
        "medium", "No Strict-Transport-Security (HSTS)",
        "Browsers may still connect over plain HTTP, so an attacker on the network can strip TLS.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        "CWE-319"),
    "x-content-type-options": (
        "low", "No X-Content-Type-Options",
        "Browsers may guess (sniff) content types and run uploaded files as scripts.",
        "Send X-Content-Type-Options: nosniff.",
        "CWE-693"),
    "referrer-policy": (
        "low", "No Referrer-Policy",
        "Full URLs (which can contain tokens or ids) can leak to other sites in the Referer header.",
        "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
        "CWE-200"),
    "permissions-policy": (
        "info", "No Permissions-Policy",
        "Browser features (camera, geolocation...) are not restricted for this page and its iframes.",
        "Send a Permissions-Policy header that turns off features the site doesn't use.",
        None),
}


def missing_headers(run):
    """Security headers missing from each page's main HTML document."""
    findings = []

    for page in run["pages"]:
        doc = main_document(page)
        if doc is None or doc["response_headers"] is None:
            continue
        url = doc["url"]
        headers = doc["response_headers"]

        for name, (severity, title, why, fix, cwe) in REQUIRED_HEADERS.items():
            # Browsers ignore HSTS sent over plain http, so it only counts on https
            if name == "strict-transport-security" and not url.startswith("https://"):
                continue
            if name in headers:
                continue
            findings.append(make_finding(
                "headers.missing", title, severity, "headers", url=url, key=name,
                description=why, fix=fix, cwe=cwe,
                evidence=f"{name} is not in the main document's response headers"))

        # Clickjacking: either X-Frame-Options or CSP frame-ancestors protects the page
        csp = headers.get("content-security-policy", "")
        if "x-frame-options" not in headers and "frame-ancestors" not in csp:
            findings.append(make_finding(
                "headers.missing", "Page can be framed (clickjacking)", "medium", "headers",
                url=url, key="x-frame-options", cwe="CWE-1021",
                description="Any site can load this page in an invisible iframe and trick users into clicking it.",
                fix="Send X-Frame-Options: DENY or CSP frame-ancestors 'self'.",
                evidence="No X-Frame-Options header and no frame-ancestors in the CSP"))

    return findings
