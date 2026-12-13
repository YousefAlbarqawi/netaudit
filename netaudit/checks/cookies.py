import base64
import re
from urllib.parse import unquote

from ..finding import make_finding, mask
from ..loader import all_records, run_time
from ..sites import same_site, host_of

# Parts of a cookie name that usually mean "this cookie logs you in".
# Names are split on _ - . first, so "sid" matches connect.sid but not inside_banner.
SESSION_PARTS = ("sid", "auth", "token", "jwt", "login", "remember", "session", "sessionid", "sessid", "jsessionid", "phpsessid")
SESSION_STARTS = ("sess", "auth", "token", "jwt")      # sessid, authToken, tokenv2 ...
SESSION_ENDS = ("sessid", "sessionid", "session", "token")  # phpsessid, laravel_session, accesstoken ...

# What a decoded cookie looks like if it holds a serialized object
SERIALIZED = {
    "rO0": "Java serialized object",
    "O:": "PHP serialized object",
    "gASV": "Python pickle",
    "\x80\x04": "Python pickle",
    "AAEAAAD": ".NET BinaryFormatter",
}

SENSITIVE_VALUE = re.compile(r"(?i)(admin|role|is_?admin|isstaff|user_?type|permission)[\"']?\s*[:=]")


def is_session(cookie):
    for part in re.split(r"[_.\-]", cookie["name"].lower()):
        if part in SESSION_PARTS or part.startswith(SESSION_STARTS) or part.endswith(SESSION_ENDS):
            return True
    return False


def site_is_https(run):
    """True if any page ended up on https (the start URL can be http and redirect)."""
    return any((page["final_url"] or "").startswith("https://") for page in run["pages"])


def site_cookies(run):
    """Each cookie of the audited site once (cookies.json repeats on every crawl page)."""
    seen = {}
    for page in run["pages"]:
        for c in page["cookies"]:
            if not isinstance(c, dict) or "name" not in c:
                continue
            if not same_site("https://" + c["domain"].lstrip("."), run["url"]):
                continue
            seen[(c["name"], c["domain"], c["path"])] = (page, c)
    return list(seen.values())


def site_url(page, cookie):
    return page["final_url"] or ("https://" + cookie["domain"].lstrip("."))


def no_secure(run):
    findings = []
    if not site_is_https(run):
        return findings  # an http-only site can't use Secure cookies anyway; https.plain_http covers it
    for page, c in site_cookies(run):
        if c["secure"]:
            continue
        severity = "medium" if is_session(c) else "low"
        findings.append(make_finding(
            "cookies.no_secure", "Cookie without Secure flag", severity, "cookies",
            url=site_url(page, c), key=c["name"], cwe="CWE-614",
            evidence=f"{c['name']} on {c['domain']}",
            description="The browser also sends this cookie over plain HTTP, where anyone on the network can read it.",
            fix="Set the Secure flag."))
    return findings


def no_httponly(run):
    findings = []
    for page, c in site_cookies(run):
        if c["httpOnly"]:
            continue
        session = is_session(c)
        findings.append(make_finding(
            "cookies.no_httponly", "Cookie readable by JavaScript (no HttpOnly)",
            "medium" if session else "info", "cookies", url=site_url(page, c), key=c["name"],
            confidence="likely" if session else "confirmed", cwe="CWE-1004",
            evidence=f"{c['name']} on {c['domain']}",
            description="Any XSS bug can steal this cookie with document.cookie." + ("" if session else " It doesn't look like a session cookie, so this may be on purpose."),
            fix="Set HttpOnly unless the site's JavaScript really needs to read it."))
    return findings


def samesite_none(run):
    findings = []
    for page, c in site_cookies(run):
        if c.get("sameSite") != "None":
            continue
        findings.append(make_finding(
            "cookies.samesite_none", "Cookie sent on cross-site requests (SameSite=None)",
            "medium" if is_session(c) else "low", "cookies", url=site_url(page, c), key=c["name"],
            cwe="CWE-352", evidence=f"{c['name']}: SameSite=None, Secure={c['secure']}",
            description="Other sites can make the browser send this cookie, which is what CSRF attacks need.",
            fix="Use SameSite=Lax (or Strict) unless the cookie has to work inside other sites."))
    return findings


def samesite_missing(run):
    """Browsers report SameSite=Lax when the server didn't set it, so we read Set-Cookie itself."""
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"] or {}
        for line in headers.get("set-cookie", "").split("\n"):
            if not line.strip():
                continue
            name = line.split("=", 1)[0].strip()
            if "samesite" in line.lower() or not is_session({"name": name}):
                continue
            findings.append(make_finding(
                "cookies.samesite_missing_session", "Session cookie without an explicit SameSite", "info", "cookies",
                url=rec["url"], key=name, cwe="CWE-352", evidence=f"set-cookie: {name}=… (no SameSite)",
                description="Chrome defaults to Lax, but other browsers and old versions send it on cross-site requests.",
                fix="Set SameSite=Lax or Strict yourself."))
    return findings


def long_lived_session(run):
    findings = []
    start = run_time(run)  # cookies.json has absolute timestamps; compare with when the capture ran
    for page, c in site_cookies(run):
        if not is_session(c) or c["expires"] in (-1, None):
            continue
        if c["expires"] - start > 30 * 86400:
            days = int((c["expires"] - start) / 86400)
            findings.append(make_finding(
                "cookies.long_lived_session", "Session cookie lives a long time", "low", "cookies",
                url=site_url(page, c), key=c["name"], cwe="CWE-613",
                evidence=f"{c['name']} expires in about {days} days",
                description="A stolen session cookie stays useful for a long time.",
                fix="Keep session cookies short-lived and renew them while the user is active."))
    return findings


def broad_domain(run):
    findings = []
    base = host_of(run["url"])
    for page, c in site_cookies(run):
        domain = c["domain"].lstrip(".")
        if c["domain"].startswith(".") and is_session(c):
            findings.append(make_finding(
                "cookies.broad_domain", "Session cookie shared with all subdomains", "low", "cookies",
                url=site_url(page, c), key=c["name"], cwe="CWE-1275",
                evidence=f"{c['name']} domain={c['domain']}",
                description=f"Every subdomain of {domain} receives it, so one weak or taken-over subdomain can steal sessions.",
                fix=f"Leave out the Domain attribute so the cookie only goes to {base}."))
    return findings


def prefix_misuse(run):
    findings = []
    for page, c in site_cookies(run):
        name = c["name"]
        problem = None
        if name.startswith("__Secure-") and not c["secure"]:
            problem = "__Secure- cookie without Secure"
        if name.startswith("__Host-") and (not c["secure"] or c["path"] != "/" or c["domain"].startswith(".")):
            problem = "__Host- cookie needs Secure, Path=/ and no Domain"
        if problem:
            findings.append(make_finding(
                "cookies.prefix_misuse", "Cookie prefix rules not met", "medium", "cookies",
                url=site_url(page, c), key=name, evidence=problem,
                description="Browsers should reject this cookie; if it still exists the prefix isn't protecting anything.",
                fix="Set the attributes the prefix requires."))
    return findings


def is_readable(text):
    """Random bytes decode to junk; real data is (almost) all printable characters."""
    if len(text) < 8:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\t")
    return printable / len(text) > 0.9


def try_decode(value):
    """Cookie value -> readable text, trying url-decoding and base64.
    Returns the plain value if nothing decodes to readable text."""
    value = unquote(value)
    candidates = [value, value.split(".")[0]]  # Flask/itsdangerous: payload.timestamp.signature
    for text in candidates:
        try:
            decoded = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", errors="replace")
        except Exception:
            continue
        if is_readable(decoded):
            return decoded
    return value


def readable_data(run):
    """Cookies that carry readable (and maybe editable) data instead of a random id."""
    findings = []
    for page, c in site_cookies(run):
        value = c["value"]
        if len(value) < 8:
            continue
        decoded = try_decode(value)
        for marker, what in SERIALIZED.items():
            if decoded.startswith(marker) or value.startswith(marker):
                findings.append(make_finding(
                    "cookies.readable_data", f"Cookie holds a {what}", "medium", "cookies",
                    url=site_url(page, c), key=c["name"], confidence="candidate", cwe="CWE-502",
                    evidence=f"{c['name']} = {mask(value, 12)}",
                    description="If the server unserializes this without checking a signature, changing it can run code on the server.",
                    fix="Store only a random session id in the cookie and keep the data on the server."))
                break
        else:
            if decoded.lstrip().startswith("{") and decoded != value:
                findings.append(make_finding(
                    "cookies.readable_data", "Cookie holds readable JSON", "info", "cookies",
                    url=site_url(page, c), key=c["name"], confidence="candidate",
                    evidence=f"{c['name']} decodes to {decoded[:60]!r}",
                    description="The data is only encoded, not encrypted. Anyone can read it; check the server rejects edited copies.",
                    fix="Don't put private data in cookies, and sign anything the server trusts."))
    return findings


def sensitive_value(run):
    """Cookies whose (decoded) value holds a role or permission the server may trust."""
    findings = []
    for page, c in site_cookies(run):
        m = SENSITIVE_VALUE.search(try_decode(c["value"]))
        if m:
            findings.append(make_finding(
                "cookies.sensitive_value", "Cookie holds a role or permission", "medium", "cookies",
                url=site_url(page, c), key=c["name"], confidence="likely", cwe="CWE-565",
                evidence=f"{c['name']}: {m.group(0)}",
                description="If the server trusts this value, a user can make themselves admin by editing it.",
                fix="Keep roles on the server, tied to the session."))
    return findings


def set_over_http(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"] or {}
        if not rec["url"].startswith("http://") or "set-cookie" not in headers:
            continue
        # Several Set-Cookie headers arrive joined by newlines
        for line in headers["set-cookie"].split("\n"):
            if not line.strip():
                continue
            name = line.split("=", 1)[0].strip()
            findings.append(make_finding(
                "cookies.set_over_http", "Cookie set over plain HTTP", "medium", "cookies",
                url=rec["url"], key=name, cwe="CWE-319", evidence=f"set-cookie: {name}=… over http",
                description="Anyone on the network can read or replace this cookie.",
                fix="Only set cookies over HTTPS."))
    return findings


def third_party_cookies(run):
    hosts = set()
    for page in run["pages"]:
        for c in page["cookies"]:
            if isinstance(c, dict) and "domain" in c and not same_site("https://" + c["domain"].lstrip("."), run["url"]):
                hosts.add(c["domain"].lstrip("."))
    if not hosts:
        return []
    return [make_finding(
        "cookies.third_party_tracking", f"{len(hosts)} other sites set cookies", "info", "cookies",
        url=run["url"], evidence=", ".join(sorted(hosts)),
        description="Cookies from other sites are usually analytics or ads. They track visitors and need consent in many countries.",
        fix="Review which of these are needed.")]


def too_many(run):
    cookies = site_cookies(run)
    size = sum(len(c["name"]) + len(c["value"]) for page, c in cookies)
    if len(cookies) <= 50 and size <= 4096:
        return []
    return [make_finding(
        "cookies.too_many", "Lots of cookie data", "info", "cookies", url=run["url"],
        evidence=f"{len(cookies)} cookies, {size} bytes",
        description="Big cookie headers can hit server limits and lock users out (cookie bombing).",
        fix="Remove cookies the site doesn't need.")]


SESSION_IN_URL = re.compile(r"(?i)[;?&](jsessionid|phpsessid|sid|sessionid|session_id|aspsessionid\w*)=([^&#;]+)")


def session_in_url(run):
    findings = []
    for page, rec in all_records(run):
        m = SESSION_IN_URL.search(rec["url"])
        if m:
            findings.append(make_finding(
                "cookies.session_in_url", "Session id in the URL", "medium", "cookies",
                url=rec["url"].split("?")[0], key=m.group(1).lower(), cwe="CWE-598",
                evidence=f"{m.group(1)}={mask(m.group(2))}",
                description="URLs end up in logs, browser history and Referer headers, so the session leaks.",
                fix="Keep the session id in a cookie only."))
    return findings
