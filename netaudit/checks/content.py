import re
from urllib.parse import urljoin

from ..finding import make_finding
from ..loader import all_records, read_html, main_document
from ..sites import same_site
from .html import parse_page

DEFAULT_PAGES = {
    "nginx welcome page": "Welcome to nginx!",
    "Apache default page": "It works!",
    "Apache Ubuntu default page": "Apache2 Ubuntu Default Page",
    "IIS default page": "IIS Windows Server",
    "Tomcat default page": "If you're seeing this, you've successfully installed Tomcat",
    "Express default": "Welcome to Express",
    "Django default": "The install worked successfully! Congratulations!",
}

ADMIN_TITLES = ("admin", "dashboard", "phpmyadmin", "jenkins", "grafana", "kibana", "control panel", "cpanel",
                "webmin", "portainer", "rabbitmq", "adminer", "wp-admin", "manage", "console")


def pages_with_html(run):
    for page in run["pages"]:
        html = read_html(page)
        if html:
            yield page, html, parse_page(page)


def meta_refresh_offsite(run):
    findings = []
    for page, html, parsed in pages_with_html(run):
        for meta in parsed.metas:
            if meta.get("http-equiv", "").lower() != "refresh":
                continue
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", meta.get("content", ""), re.I)
            if m and not same_site(urljoin(page["final_url"], m.group(1)), run["url"]):
                findings.append(make_finding(
                    "content.meta_refresh_offsite", "Page auto-redirects to another site", "low", "content",
                    url=page["final_url"], key=m.group(1), cwe="CWE-601", evidence=meta.get("content"),
                    description="If the target comes from user input this is an open redirect.",
                    fix="Check where the target comes from."))
    return findings


def base_tag(run):
    findings = []
    for page, html, parsed in pages_with_html(run):
        for base in parsed.bases:
            href = base.get("href", "")
            if href:
                findings.append(make_finding(
                    "content.base_tag", "Page uses a <base> tag", "low" if not same_site(urljoin(page["final_url"], href), run["url"]) else "info",
                    "content", url=page["final_url"], key=href, evidence=f"<base href=\"{href}\">",
                    description="Every relative URL on the page goes through this base. With HTML injection an attacker can change it and load scripts from their server.",
                    fix="Add base-uri 'self' (or 'none') to the CSP."))
    return findings


def dangling_markup(run):
    findings = []
    rx = re.compile(r"<(?:img|a|link|meta)[^>]+(?:src|href)\s*=\s*['\"][^'\"]{300,}", re.I)
    for page, html, parsed in pages_with_html(run):
        m = rx.search(html)
        if m:
            findings.append(make_finding(
                "content.dangling_markup", "Unclosed attribute in HTML", "info", "content", url=page["final_url"],
                confidence="candidate", evidence=m.group(0)[:150],
                description="A very long attribute value may be an unclosed quote, which can leak page content to another server.",
                fix="Check the template output is escaped and closed."))
    return findings


def autofill_hidden(run):
    findings = []
    for page, html, parsed in pages_with_html(run):
        for form in parsed.forms:
            for i in form["inputs"]:
                auto = i.get("autocomplete", "").lower()
                if i.get("type", "").lower() == "hidden" and any(w in auto for w in ("email", "cc-", "tel", "address", "name")):
                    findings.append(make_finding(
                        "content.autofill_hidden", "Hidden field asks for autofill data", "low", "content",
                        url=page["final_url"], key=i.get("name", auto), cwe="CWE-359", evidence=f"hidden input autocomplete={auto}",
                        description="A hidden field that the browser autofills can quietly collect the user's personal data.",
                        fix="Remove autocomplete from hidden fields."))
    return findings


def default_pages(run):
    findings = []
    for page, html, parsed in pages_with_html(run):
        for name, text in DEFAULT_PAGES.items():
            if text in html:
                findings.append(make_finding(
                    "content.default_pages", f"{name} is showing", "low", "content", url=page["final_url"],
                    key=name, cwe="CWE-1188", evidence=text,
                    description="A default install page means a server or app was left unconfigured, often with default credentials.",
                    fix="Remove the default page, or the server if it's unused."))
    return findings


def admin_panels(run):
    findings = []
    for page, html, parsed in pages_with_html(run):
        m = re.search(r"<title[^>]*>([^<]{0,120})</title>", html, re.I)
        title = m.group(1).strip().lower() if m else ""
        url = (page["final_url"] or "").lower()
        hits = [w for w in ADMIN_TITLES if re.search(rf"\b{w}\b", title) or re.search(rf"/{w}(?:/|$|\?)", url)]
        if hits:
            findings.append(make_finding(
                "content.admin_panels", "Admin or management page reachable", "info", "content", url=page["final_url"],
                key=hits[0], confidence="candidate", evidence=f"title: {title or '-'}",
                description="Admin panels are worth testing for default passwords and missing access control. Ideally they aren't public at all.",
                fix="Put admin interfaces behind a VPN or IP allow-list."))
    return findings


def service_worker(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"] or {}
        # Browsers send "Service-Worker: script" when they fetch a service worker
        if "service-worker-allowed" in headers or (rec["request_headers"] or {}).get("service-worker") == "script":
            findings.append(make_finding(
                "content.service_worker", "Service worker in use", "info", "content", url=rec["url"],
                evidence=f"service-worker-allowed: {headers.get('service-worker-allowed', '-')}",
                description="A service worker sits between the page and the network and survives reloads. If an attacker can upload a script on this origin they may register their own.",
                fix="Keep the scope narrow and don't serve user files from the same origin."))
    return findings


def appcache(run):
    findings = []
    for page, html, parsed in pages_with_html(run):
        if re.search(r"<html[^>]+manifest\s*=", html, re.I):
            findings.append(make_finding(
                "content.manifest_cache", "Old AppCache manifest", "info", "content", url=page["final_url"],
                description="AppCache is removed from browsers and can keep stale or poisoned pages around.",
                fix="Remove the manifest attribute."))
    return findings


def charset_missing(run):
    findings = []
    for page, html, parsed in pages_with_html(run):
        doc = main_document(page)
        content_type = ((doc or {}).get("response_headers") or {}).get("content-type", "")
        has_meta = any(m.get("charset") or "charset" in m.get("content", "").lower() for m in parsed.metas)
        if "charset" not in content_type.lower() and not has_meta:
            findings.append(make_finding(
                "content.charset_missing", "No character set anywhere", "info", "content", url=page["final_url"],
                description="Neither the header nor a <meta> sets the charset, so browsers guess it.",
                fix="Add <meta charset=\"utf-8\"> and charset=utf-8 to Content-Type."))
    return findings
