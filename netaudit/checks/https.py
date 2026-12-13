import ipaddress
import re
from datetime import datetime
from urllib.parse import urlparse

from ..finding import make_finding
from ..loader import all_records, main_document, run_time
from ..sites import host_of
from .html import parse_page

ACTIVE_TYPES = ("script", "stylesheet", "xhr", "fetch", "websocket", "eventsource", "document")
OLD_TLS = ("SSL", "TLS 1.0", "TLS 1.1")


def plain_http(run):
    findings = []
    for page in run["pages"]:
        if page["final_url"] and page["final_url"].startswith("http://"):
            findings.append(make_finding(
                "https.plain_http", "Page served over plain HTTP", "high", "https", url=page["final_url"],
                cwe="CWE-319", evidence=f"final URL {page['final_url']}",
                description="Anyone on the network (public Wi-Fi, ISP) can read and change the page.",
                fix="Serve the site over HTTPS and redirect HTTP to HTTPS."))
    return findings


def no_http_to_https(run):
    """Started on http:// and the redirect chain never went to https."""
    if not run["url"].startswith("http://"):
        return []
    for page in run["pages"]:
        if page["final_url"] and page["final_url"].startswith("https://"):
            return []
    return [make_finding(
        "https.no_http_to_https", "HTTP doesn't redirect to HTTPS", "medium", "https", url=run["url"],
        cwe="CWE-319", evidence=f"{run['url']} stayed on http",
        description="Users who type the address without https:// stay on an unencrypted connection.",
        fix="Redirect every http:// request to https:// with a 301.")]


def downgrade_redirect(run):
    findings = []
    for page, rec in all_records(run):
        chain = rec.get("redirect_chain") or []
        for a, b in zip(chain, chain[1:]):
            if a.startswith("https://") and b.startswith("http://"):
                findings.append(make_finding(
                    "https.https_to_http_redirect", "HTTPS redirects to HTTP", "medium", "https", url=a,
                    key=host_of(a), cwe="CWE-319", evidence=f"{a} -> {b}",
                    description="The redirect throws away encryption; anything sent after it can be read.",
                    fix="Redirect to https:// URLs only."))
    return findings


def mixed_content(run):
    """http:// resources on https pages: from the requests, plus the browser's
    console warnings (blocked requests never show up as records). Both use the
    resource URL as key, so merge_findings joins them into one finding."""
    findings = mixed_console(run)
    for page in run["pages"]:
        if not (page["final_url"] or "").startswith("https://"):
            continue
        for rec in page["records"]:
            if not rec["url"].startswith(("http://", "ws://")):
                continue
            if rec["resource_type"] in ACTIVE_TYPES or rec["url"].startswith("ws://"):
                findings.append(make_finding(
                    "https.mixed_content", "HTTPS page loads scripts or data over HTTP", "medium", "https",
                    url=page["final_url"], key=rec["url"], cwe="CWE-319",
                    evidence=f"{rec['resource_type']}: {rec['url']}",
                    description="A network attacker can swap this file and run their own code on the page. Browsers block most of it, which also breaks the page.",
                    fix="Load every resource over https://."))
            else:
                findings.append(make_finding(
                    "https.mixed_content", "HTTPS page loads images or media over HTTP", "low", "https",
                    url=page["final_url"], key=rec["url"], cwe="CWE-319",
                    evidence=f"{rec['resource_type']}: {rec['url']}",
                    description="An attacker can see or replace these files, and the padlock shows the page as not fully secure.",
                    fix="Load every resource over https://."))
    return findings


def mixed_console(run):
    """Mixed-content warnings from the console. Called by mixed_content."""
    findings = []
    for page in run["pages"]:
        for entry in page["console"]:
            text = entry.get("text") or ""
            if "Mixed Content" not in text:
                continue
            m = re.search(r"insecure [\w ]*'([^']+)'", text)
            resource = m.group(1) if m else text[:120]
            if any(r["url"] == resource for r in page["records"]):
                continue  # the request itself is already reported by mixed_content
            findings.append(make_finding(
                "https.mixed_content", "HTTPS page loads scripts or data over HTTP", "medium", "https",
                url=page["final_url"], key=resource, cwe="CWE-319", evidence=text[:300],
                description="The page tried to load something over plain HTTP.",
                fix="Load every resource over https://."))
    return findings


def form_to_http(run):
    findings = []
    for page in run["pages"]:
        if not (page["final_url"] or "").startswith("https://"):
            continue
        for form in parse_page(page).forms:
            if form.get("action", "").startswith("http://"):
                findings.append(make_finding(
                    "https.form_to_http", "Form on HTTPS page submits over HTTP", "high", "https",
                    url=page["final_url"], key=form["action"], cwe="CWE-319",
                    evidence=f"<form action=\"{form['action']}\">",
                    description="Whatever the user types is sent unencrypted.",
                    fix="Use an https:// (or relative) form action."))
    return findings


def plain_websocket(run):
    findings = []
    for page in run["pages"]:
        for ws in page["websockets"]:
            if ws["url"].startswith("ws://"):
                findings.append(make_finding(
                    "https.ws_plain", "WebSocket without TLS (ws://)", "medium", "https",
                    url=page["final_url"], key=ws["url"], cwe="CWE-319", evidence=ws["url"],
                    description="Messages on this socket can be read and changed by anyone on the network.",
                    fix="Use wss://."))
    return findings


def tls_records(run):
    """One record per host that has TLS details."""
    seen = {}
    for page, rec in all_records(run):
        if rec.get("tls") and rec.get("host") and rec["host"] not in seen:
            seen[rec["host"]] = rec
    return seen.values()


def old_tls(run):
    findings = []
    for rec in tls_records(run):
        protocol = rec["tls"].get("protocol") or ""
        if protocol.startswith(OLD_TLS):
            findings.append(make_finding(
                "https.old_tls", f"Old TLS version ({protocol})", "medium", "https", url=rec["url"],
                key=rec["host"], cwe="CWE-327", evidence=f"{rec['host']}: {protocol}",
                description="TLS 1.0/1.1 have known weaknesses and are turned off in modern browsers.",
                fix="Support only TLS 1.2 and 1.3."))
    return findings


def certificate_dates(run):
    findings = []
    now = run_time(run)
    for rec in tls_records(run):
        tls = rec["tls"]
        valid_to, valid_from = tls.get("valid_to"), tls.get("valid_from")
        if valid_to and valid_to < now:
            findings.append(make_finding(
                "https.cert_dates", "Expired TLS certificate", "high", "https", url=rec["url"],
                key=f"expired {rec['host']}", cwe="CWE-298", evidence=f"{rec['host']} expired {datetime.fromtimestamp(valid_to):%Y-%m-%d}",
                description="Browsers show a warning; users who click through are open to interception.",
                fix="Renew the certificate and automate renewal."))
        elif valid_to and valid_to - now < 30 * 86400:
            findings.append(make_finding(
                "https.cert_dates", "TLS certificate expires within 30 days", "low", "https", url=rec["url"],
                key=f"expiring {rec['host']}", evidence=f"{rec['host']} expires {datetime.fromtimestamp(valid_to):%Y-%m-%d}",
                description="The site will show certificate errors if it isn't renewed in time.",
                fix="Renew the certificate (or check automatic renewal works)."))
        if valid_from and valid_from > now:
            findings.append(make_finding(
                "https.cert_dates", "TLS certificate not valid yet", "high", "https", url=rec["url"],
                key=f"not yet valid {rec['host']}", cwe="CWE-298", evidence=f"{rec['host']} valid from {datetime.fromtimestamp(valid_from):%Y-%m-%d}",
                description="Browsers reject it.",
                fix="Check the certificate dates and the server clock."))
    return findings


def self_signed(run):
    findings = []
    for rec in tls_records(run):
        subject = rec["tls"].get("subject")
        if subject and subject == rec["tls"].get("issuer"):
            findings.append(make_finding(
                "https.self_signed", "Self-signed certificate", "medium", "https", url=rec["url"],
                key=rec["host"], confidence="likely", cwe="CWE-295", evidence=f"issuer = subject = {subject}",
                description="Browsers don't trust it, so users learn to click through warnings.",
                fix="Use a certificate from a public CA (Let's Encrypt is free)."))
    return findings


def navigation_cert_error(run):
    findings = []
    for page in run["pages"]:
        error = page["meta"].get("nav_error") or ""
        if "ERR_CERT" in error or "SSL" in error:
            findings.append(make_finding(
                "https.nav_error_cert", "Browser refused the certificate", "high", "https",
                url=page["url"], cwe="CWE-295", evidence=error,
                description="The browser couldn't verify the site's certificate, so visitors see an error page.",
                fix="Fix the certificate (expired, wrong name, missing intermediate, untrusted CA)."))
    return findings


def hsts_preload(run):
    page = run["pages"][0] if run["pages"] else None
    doc = main_document(page) if page else None
    if not doc or not doc["response_headers"]:
        return []
    hsts = doc["response_headers"].get("strict-transport-security", "")
    if not hsts or "preload" in hsts.lower():
        return []
    return [make_finding(
        "https.hsts_preload_missing", "HSTS not marked for preload", "info", "https", url=doc["url"],
        evidence=hsts,
        description="The very first visit can still be downgraded to HTTP. Preloading builds HTTPS-only into browsers.",
        fix="Add preload and submit the domain at hstspreload.org, once every subdomain is HTTPS.")]


def unusual_hosts(run):
    findings = []
    for page, rec in all_records(run):
        parsed = urlparse(rec["url"])
        if parsed.scheme not in ("http", "https", "ws", "wss"):
            continue
        try:
            ipaddress.ip_address(parsed.hostname or "")
            findings.append(make_finding(
                "https.unusual_hosts", "Request to a raw IP address", "info", "https", url=rec["url"],
                key=f"ip {parsed.hostname}", evidence=rec["url"],
                description="Certificates rarely cover IPs, and IP addresses often point to servers missed by other protections.",
                fix="Use a hostname."))
        except ValueError:
            pass
        port = parsed.port
        if port and port not in (80, 443):
            findings.append(make_finding(
                "https.unusual_hosts", "Service on a non-standard port", "info", "https", url=rec["url"],
                key=f"port {host_of(rec['url'])}:{port}", evidence=rec["url"],
                description="Extra ports are often admin, dev or API services that get less hardening.",
                fix="Check this service is meant to be public."))
    return findings
