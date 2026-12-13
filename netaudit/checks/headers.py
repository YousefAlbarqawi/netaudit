import re

from ..finding import make_finding
from ..loader import main_document, all_records, read_body, read_html
from ..sites import same_site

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


# ---- weak values ----------------------------------------------------------

# Things in script-src / default-src that let an attacker's script run anyway
CSP_BAD_SOURCES = {
    "'unsafe-inline'": ("medium", "Inline scripts are allowed, so most XSS still works."),
    "'unsafe-eval'": ("low", "eval() and new Function() are allowed."),
    "*": ("medium", "Scripts can load from any site."),
    "data:": ("medium", "Scripts can be loaded from data: URLs, which an attacker can write."),
    "http:": ("medium", "Scripts can load from any http site."),
    "https:": ("medium", "Scripts can load from any https site."),
}


def parse_csp(csp):
    """"default-src 'self'; img-src *" -> {"default-src": ["'self'"], "img-src": ["*"]}"""
    directives = {}
    for part in csp.split(";"):
        words = part.split()
        if words:
            directives[words[0].lower()] = [w.lower() for w in words[1:]]
    return directives


def documents(run):
    """(url, response headers) of every page's main HTML document."""
    for page in run["pages"]:
        doc = main_document(page)
        if doc and doc["response_headers"] is not None:
            yield page, doc["url"], doc["response_headers"]


def weak_csp(run):
    findings = []
    for page, url, headers in documents(run):
        csp = headers.get("content-security-policy")
        if not csp:
            continue
        directives = parse_csp(csp)
        script_src = directives.get("script-src", directives.get("default-src"))
        if script_src is None:
            findings.append(make_finding(
                "headers.csp_weak", "CSP doesn't limit scripts", "medium", "headers", url=url,
                key="no script-src", cwe="CWE-693", evidence=csp,
                description="The CSP has neither script-src nor default-src, so scripts aren't restricted at all.",
                fix="Add script-src (or default-src) 'self'."))
            continue

        # A nonce or hash makes browsers ignore 'unsafe-inline'
        has_nonce = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script_src)
        for source, (severity, why) in CSP_BAD_SOURCES.items():
            if source not in script_src:
                continue
            if source == "'unsafe-inline'" and has_nonce:
                continue
            findings.append(make_finding(
                "headers.csp_weak", f"Weak CSP: {source} in script-src", severity, "headers", url=url,
                key=source, cwe="CWE-693", description=why, evidence=csp,
                fix=f"Remove {source} from script-src. Use nonces or hashes for inline scripts."))

        for name in ("object-src", "base-uri"):
            if name in directives or (name == "object-src" and "default-src" in directives):
                continue
            findings.append(make_finding(
                "headers.csp_weak", f"CSP has no {name}", "low", "headers", url=url, key=name,
                cwe="CWE-693", evidence=csp,
                description=f"Without {name} an attacker can still inject plugins or change where relative scripts load from.",
                fix=f"Add {name} 'none' (or 'self')."))
    return findings


def csp_report_only(run):
    findings = []
    for page, url, headers in documents(run):
        if "content-security-policy-report-only" in headers and "content-security-policy" not in headers:
            findings.append(make_finding(
                "headers.csp_report_only", "CSP is only in report-only mode", "low", "headers", url=url,
                cwe="CWE-693", evidence=headers["content-security-policy-report-only"],
                description="Report-only CSP only logs violations, it doesn't block anything.",
                fix="Once the reports are clean, send it as Content-Security-Policy."))
    return findings


def csp_meta_only(run):
    findings = []
    for page, url, headers in documents(run):
        if "content-security-policy" in headers:
            continue
        html = read_html(page).lower()
        if 'http-equiv="content-security-policy"' in html or "http-equiv='content-security-policy'" in html:
            findings.append(make_finding(
                "headers.csp_meta_only", "CSP only set in a <meta> tag", "low", "headers", url=url,
                cwe="CWE-693", evidence="<meta http-equiv=Content-Security-Policy> with no CSP header",
                description="A meta CSP can't use frame-ancestors or report-uri, and only applies after the tag is parsed.",
                fix="Send the policy as an HTTP header instead."))
    return findings


def weak_hsts(run):
    findings = []
    for page, url, headers in documents(run):
        hsts = headers.get("strict-transport-security")
        if not hsts or not url.startswith("https://"):
            continue
        match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        max_age = int(match.group(1)) if match else 0
        if max_age == 0:
            findings.append(make_finding(
                "headers.hsts_weak", "HSTS turned off (max-age=0)", "medium", "headers", url=url,
                key="max-age=0", cwe="CWE-319", evidence=hsts,
                description="max-age=0 tells browsers to forget HSTS, so the site isn't protected at all.",
                fix="Use max-age=31536000 (one year)."))
        elif max_age < 15552000:  # 180 days
            findings.append(make_finding(
                "headers.hsts_weak", "HSTS max-age is too short", "low", "headers", url=url,
                key="max-age", cwe="CWE-319", evidence=hsts,
                description="A short max-age means browsers forget to force HTTPS soon after a visit.",
                fix="Use max-age=31536000 (one year)."))
        if "includesubdomains" not in hsts.lower():
            findings.append(make_finding(
                "headers.hsts_weak", "HSTS doesn't cover subdomains", "info", "headers", url=url,
                key="includeSubDomains", cwe="CWE-319", evidence=hsts,
                description="Subdomains can still be reached over plain HTTP and used to set cookies.",
                fix="Add includeSubDomains once every subdomain supports HTTPS."))
    return findings


def invalid_xfo(run):
    findings = []
    for page, url, headers in documents(run):
        xfo = headers.get("x-frame-options")
        if xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
            findings.append(make_finding(
                "headers.xfo_invalid", "X-Frame-Options has an invalid value", "low", "headers", url=url,
                cwe="CWE-1021", evidence=f"x-frame-options: {xfo}",
                description="Browsers ignore values other than DENY and SAMEORIGIN (ALLOW-FROM is no longer supported), so the page can be framed.",
                fix="Use DENY or SAMEORIGIN, or CSP frame-ancestors for an allow-list."))
    return findings


def xss_protection(run):
    findings = []
    for page, url, headers in documents(run):
        value = headers.get("x-xss-protection")
        if value and value.strip().startswith("1"):
            findings.append(make_finding(
                "headers.xss_protection", "Old X-XSS-Protection filter turned on", "info", "headers", url=url,
                evidence=f"x-xss-protection: {value}",
                description="The browser XSS filter is gone from modern browsers and could itself cause leaks in old ones.",
                fix="Send X-XSS-Protection: 0 and rely on a CSP instead."))
    return findings


def unsafe_referrer(run):
    findings = []
    for page, url, headers in documents(run):
        value = headers.get("referrer-policy", "").lower()
        for bad in ("unsafe-url", "no-referrer-when-downgrade"):
            if bad in value:
                findings.append(make_finding(
                    "headers.referrer_unsafe", f"Referrer-Policy {bad} leaks full URLs", "low", "headers",
                    url=url, key=bad, cwe="CWE-200", evidence=f"referrer-policy: {value}",
                    description="The full URL, with its query string, is sent to every other site the page links to or loads from.",
                    fix="Use strict-origin-when-cross-origin."))
    return findings


def cross_origin_isolation(run):
    findings = []
    for page, url, headers in documents(run):
        if "cross-origin-opener-policy" not in headers:
            findings.append(make_finding(
                "headers.coop_coep_corp", "No Cross-Origin-Opener-Policy", "info", "headers", url=url,
                key="cross-origin-opener-policy",
                description="Pages this one opens (or that open it) keep a handle to its window, which helps some cross-site leaks.",
                fix="Send Cross-Origin-Opener-Policy: same-origin."))
    return findings


def duplicate_headers(run):
    """Two copies of a header get joined with ", " (or a newline). For these
    headers that usually means two policies that fight each other."""
    findings = []
    for page, url, headers in documents(run):
        xfo = headers.get("x-frame-options", "")
        if "," in xfo or "\n" in xfo:
            findings.append(make_finding(
                "headers.duplicate_conflict", "X-Frame-Options sent twice", "low", "headers", url=url,
                key="x-frame-options", evidence=f"x-frame-options: {xfo}",
                description="With two values browsers may ignore the header completely.",
                fix="Send X-Frame-Options once."))
        csp = headers.get("content-security-policy", "")
        if "\n" in csp:
            findings.append(make_finding(
                "headers.duplicate_conflict", "Two Content-Security-Policy headers", "info", "headers", url=url,
                key="content-security-policy", evidence=csp,
                description="Both policies apply, so a script must pass both. Usually a sign two layers (app and proxy) set it.",
                fix="Set the CSP in one place."))
    return findings


def sensitive_cache(run):
    """Pages that set cookies or answered a logged-in request, but can be cached."""
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"]
        if headers is None or rec["resource_type"] not in ("document", "xhr", "fetch"):
            continue
        request = rec["request_headers"] or {}
        personal = "set-cookie" in headers or "authorization" in request
        cache = headers.get("cache-control", "").lower()
        if personal and "no-store" not in cache and "private" not in cache:
            findings.append(make_finding(
                "headers.cache_sensitive", "Personal response can be cached", "medium", "headers",
                url=rec["url"], confidence="likely", cwe="CWE-524",
                evidence=f"cache-control: {cache or '(none)'}; " + ("sets a cookie" if "set-cookie" in headers else "request had Authorization"),
                description="Shared caches (proxies, CDNs) or the browser may store this response and show it to someone else.",
                fix="Send Cache-Control: no-store (or private) on responses with personal data or Set-Cookie."))
    return findings


def content_type_problems(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"]
        if headers is None or rec["status"] != 200 or not same_site(rec["url"], run["url"]):
            continue
        content_type = headers.get("content-type", "").lower()
        if not content_type and rec.get("bytes"):
            findings.append(make_finding(
                "headers.content_type_missing", "Response without Content-Type", "low", "headers",
                url=rec["url"], key="missing", cwe="CWE-430",
                description="The browser has to guess the type and may treat it as HTML or script.",
                fix="Send a Content-Type on every response."))
        elif "text/html" in content_type and "charset" not in content_type and rec["resource_type"] == "document":
            findings.append(make_finding(
                "headers.content_type_missing", "HTML without a charset", "info", "headers",
                url=rec["url"], key="charset", evidence=f"content-type: {content_type}",
                description="Without a charset some browsers guess the encoding, which old XSS tricks (UTF-7) relied on.",
                fix="Send Content-Type: text/html; charset=utf-8."))
    return findings


def nosniff_on_assets(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"]
        if headers is None or rec["resource_type"] not in ("script", "stylesheet"):
            continue
        if same_site(rec["url"], run["url"]) and "x-content-type-options" not in headers:
            findings.append(make_finding(
                "headers.nosniff_on_assets", "Scripts and styles sent without nosniff", "info", "headers",
                url=rec["url"], description="Browsers may run files with the wrong type as scripts.",
                fix="Send X-Content-Type-Options: nosniff on every response, not just pages."))
    return findings


def json_as_html(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"]
        if headers is None or "text/html" not in headers.get("content-type", ""):
            continue
        if rec["resource_type"] not in ("xhr", "fetch"):
            continue
        body = (read_body(page, rec) or "").lstrip()
        if body.startswith(("{", "[")):
            findings.append(make_finding(
                "headers.json_as_html", "JSON served as text/html", "medium", "headers", url=rec["url"],
                confidence="likely", cwe="CWE-79", evidence=f"content-type: {headers['content-type']}; body starts with {body[:40]!r}",
                description="If an attacker gets user input into this JSON and links to it directly, the browser renders it as HTML (XSS).",
                fix="Send Content-Type: application/json."))
    return findings
