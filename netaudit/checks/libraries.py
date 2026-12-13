import re

from ..finding import make_finding
from ..loader import all_records, read_body
from ..sites import same_site
from .html import parse_page

# Hand-kept list: library -> [(fixed in version, what's wrong), ...].
# A version below "fixed in" has the problem. "999" means never fixed (end-of-life).
# JavaScript rows checked against the retire.js database (RetireJS/retire.js,
# repository/jsrepository.json) on 2026-12-14. Only the main issues per library
# are listed; libraries.inventory reminds people to check the full database.
# Server rows (php, apache, nginx, openssl, iis) and CMS rows are end-of-life
# markers from each project's own release pages, not CVE lists.
VULNERABLE = {
    "jquery": [("1.9.0", "CVE-2012-6708, CVE-2020-7656: selector or load() can run HTML"),
               ("3.0.0", "CVE-2015-9251: cross-domain ajax can run script"),
               ("3.4.0", "CVE-2019-11358: prototype pollution in $.extend"),
               ("3.5.0", "CVE-2020-11022, CVE-2020-11023: XSS in .html() and DOM methods"),
               ("3.0.0", "jQuery 1.x and 2.x are end-of-life")],
    "jquery-ui": [("1.10.0", "CVE-2010-5312, CVE-2012-6662: XSS in dialog title and tooltip"),
                  ("1.12.0", "CVE-2016-7103: XSS in dialog closeText"),
                  ("1.13.0", "CVE-2021-41182/41183/41184: XSS in datepicker and position"),
                  ("1.13.2", "CVE-2022-31160: XSS in checkboxradio")],
    "jquery-migrate": [("1.2.2", "XSS: selectors read as HTML")],
    "bootstrap": [("3.4.0", "CVE-2018-20676, CVE-2018-20677: XSS in tooltip and affix"),
                  ("3.4.2", "CVE-2024-6485, CVE-2025-1647: XSS through data-* attributes"),
                  ("4.1.2", "CVE-2018-14040/14041/14042: XSS in collapse, scrollspy, tooltip"),
                  ("4.3.1", "CVE-2019-8331: XSS in tooltip/popover"),
                  ("4.0.0", "Bootstrap 3 and older are end-of-life")],
    "angularjs": [("1.7.9", "CVE-2019-10768: prototype pollution"),
                  ("1.8.0", "CVE-2020-7676: XSS through JQLite"),
                  ("999", "AngularJS is end-of-life since 2022 and has unfixed ReDoS/XSS bugs")],
    "lodash": [("4.17.12", "CVE-2019-10744: prototype pollution"),
               ("4.17.19", "CVE-2020-8203: prototype pollution"),
               ("4.17.21", "CVE-2021-23337: command injection in _.template")],
    "underscore": [("1.12.1", "CVE-2021-23358: code injection in _.template")],
    "moment": [("2.29.2", "CVE-2022-24785: path traversal through locale names"),
               ("2.29.4", "CVE-2022-31129: ReDoS")],
    "handlebars": [("4.5.3", "CVE-2019-20920: code execution through lookup helper"),
                   ("4.7.7", "CVE-2021-23369, CVE-2021-23383: code execution and prototype pollution"),
                   ("4.7.9", "several template-injection code execution bugs fixed in 4.7.9")],
    "dompurify": [("2.0.17", "CVE-2020-26870: mXSS bypass"),
                  ("2.4.2", "CVE-2024-48910: prototype pollution"),
                  ("3.1.3", "CVE-2024-45801, CVE-2024-47875: bypasses"),
                  ("3.2.4", "CVE-2025-26791: XSS bypass")],
    "vue": [("2.5.17", "XSS in server-side rendering"),
            ("3.0.0", "CVE-2024-9506: ReDoS; Vue 2 is end-of-life since 2023")],
    "react-dom": [("16.4.2", "CVE-2018-6341: XSS through attribute names in SSR")],
    "prototype": [("1.7.4", "CVE-2020-27511: ReDoS in stripTags")],
    "knockout": [("3.5.0", "CVE-2019-14862: XSS through attribute bindings (old IE)")],
    "ckeditor": [("4.18.0", "CVE-2022-24728 and earlier: sanitizer bypasses and XSS"),
                 ("4.21.0", "CVE-2023-28439: XSS in iframe and media embed")],
    "tinymce": [("5.10.0", "CVE-2024-21910 and earlier: URLs and HTML not cleaned (XSS)"),
                ("6.7.3", "CVE-2023-45818/45819/48219: XSS and mXSS"),
                ("7.2.0", "CVE-2024-38356, CVE-2024-38357: XSS")],
    "php": [("8.1", "PHP before 8.1 no longer gets security fixes")],
    "apache": [("2.4.0", "Apache 2.2 and older are end-of-life")],
    "nginx": [("1.20.0", "CVE-2021-23017: resolver bug; old nginx no longer gets fixes")],
    "openssl": [("3.0.0", "OpenSSL 1.x is end-of-life")],
    "iis": [("10.0", "old Windows Server, out of support")],
    "wordpress": [("6.4", "old WordPress core with public vulnerabilities")],
    "drupal": [("10.0", "Drupal 7/9 are end-of-life")],
    "joomla": [("4.4", "old Joomla with public vulnerabilities")],
}

# Where we look for "name version". Each regex has (name)(version) groups or a fixed name.
URL_PATTERNS = [
    r"/(jquery|jquery-ui|jquery-migrate|bootstrap|lodash|underscore|moment|handlebars|dompurify|vue|knockout|angular(?:js)?)[.-]v?(\d+\.\d+(?:\.\d+)?)(?:[.-]min)?\.js",
    r"/(jquery|jquery-ui|jqueryui|bootstrap|lodash\.js|lodash|underscore\.js|moment\.js|handlebars\.js|dompurify|vue|angular\.js|angularjs|react-dom|knockout)/v?(\d+\.\d+(?:\.\d+)?)/",
    r"/(jquery|jquery-ui|bootstrap|lodash|underscore|moment|handlebars|dompurify|vue|react-dom|angular|knockout)@v?(\d+\.\d+(?:\.\d+)?)",
]
BANNER_PATTERNS = {
    "jquery": r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
    "jquery-ui": r"jQuery UI - v(\d+\.\d+\.\d+)",
    "bootstrap": r"Bootstrap v(\d+\.\d+\.\d+)",
    "angularjs": r"AngularJS v(\d+\.\d+\.\d+)",
    "lodash": r"(?:lodash|Lo-Dash) (\d+\.\d+\.\d+)",
    "underscore": r"Underscore\.js (\d+\.\d+\.\d+)",
    "moment": r"//! moment\.js\s*\n//! version : (\d+\.\d+\.\d+)",
    "handlebars": r"handlebars v(\d+\.\d+\.\d+)",
    "dompurify": r"DOMPurify (\d+\.\d+\.\d+)",
    "vue": r"Vue\.js v(\d+\.\d+\.\d+)",
    "react-dom": r"react-dom\.production\.min\.js[^\n]*\n[^\n]*v(\d+\.\d+\.\d+)|React v(\d+\.\d+\.\d+)",
    "knockout": r"Knockout JavaScript library v(\d+\.\d+\.\d+)",
}
HEADER_PATTERNS = {
    "php": r"PHP/(\d+\.\d+(?:\.\d+)?)",
    "apache": r"Apache/(\d+\.\d+\.\d+)",
    "nginx": r"nginx/(\d+\.\d+\.\d+)",
    "openssl": r"OpenSSL/(\d+\.\d+\.\d+)",
    "iis": r"Microsoft-IIS/(\d+\.\d+)",
}
GENERATOR_PATTERNS = {
    "wordpress": r"WordPress (\d+\.\d+(?:\.\d+)?)",
    "drupal": r"Drupal (\d+)",
    "joomla": r"Joomla! (\d+\.\d+)",
}
NAME_FIXES = {"jqueryui": "jquery-ui", "lodash.js": "lodash", "underscore.js": "underscore", "moment.js": "moment",
              "handlebars.js": "handlebars", "angular.js": "angularjs", "angular": "angularjs"}


def version_tuple(text):
    """"1.9.1" -> (1, 9, 1). Missing parts count as 0."""
    parts = [int(p) for p in re.findall(r"\d+", text)[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


def detect(run):
    """{(name, version): (where we saw it, url)}"""
    found = {}

    def add(name, version, how, url):
        name = NAME_FIXES.get(name.lower(), name.lower())
        if version and (name, version) not in found:
            found[(name, version)] = (how, url)

    for page, rec in all_records(run):
        for rx in URL_PATTERNS:
            m = re.search(rx, rec["url"], re.I)
            if m:
                add(m.group(1), m.group(2), "script URL", rec["url"])
        if rec["resource_type"] == "script":
            head = (read_body(page, rec) or "")[:3000]
            for name, rx in BANNER_PATTERNS.items():
                m = re.search(rx, head)
                if m:
                    add(name, next(g for g in m.groups() if g), "banner comment", rec["url"])
        headers = rec["response_headers"] or {}
        if same_site(rec["url"], run["url"]):
            served_by = headers.get("server", "") + " " + headers.get("x-powered-by", "")
            for name, rx in HEADER_PATTERNS.items():
                m = re.search(rx, served_by)
                if m:
                    add(name, m.group(1), "response header", rec["url"])
        m = re.search(r"/wp-content/plugins/([\w-]+)/.*[?&]ver=(\d+\.\d+(?:\.\d+)?)", rec["url"])
        if m:
            add(f"wp-plugin:{m.group(1)}", m.group(2), "WordPress plugin URL", rec["url"])

    for page in run["pages"]:
        for meta in parse_page(page).metas:
            if meta.get("name", "").lower() == "generator":
                for name, rx in GENERATOR_PATTERNS.items():
                    m = re.search(rx, meta.get("content", ""))
                    if m:
                        add(name, m.group(1), "meta generator", page["final_url"])
    return found


def detected(run):
    """detect() once per run, shared by the three checks below."""
    if "_libraries" not in run:
        run["_libraries"] = detect(run)
    return run["_libraries"]


def vulnerable(run):
    findings = []
    for (name, version), (how, url) in detected(run).items():
        problems = [why for fixed_in, why in VULNERABLE.get(name, [])
                    if version_tuple(version) < version_tuple(fixed_in) and "end-of-life" not in why]
        if problems:
            findings.append(make_finding(
                "libraries.vulnerable", f"{name} {version} has known vulnerabilities", "medium", "libraries",
                url=url, key=f"{name}@{version}", confidence="likely", cwe="CWE-1395",
                evidence=f"found by {how}: {url}\n" + "\n".join(problems),
                description="This version has public security bugs. Whether they're exploitable depends on how the site uses it.",
                fix=f"Upgrade {name} to the latest version."))
    return findings


def end_of_life(run):
    findings = []
    for (name, version), (how, url) in detected(run).items():
        for fixed_in, why in VULNERABLE.get(name, []):
            if fixed_in == "999" or ("end-of-life" in why and version_tuple(version) < version_tuple(fixed_in)):
                findings.append(make_finding(
                    "libraries.eol", f"{name} {version} is no longer maintained", "low", "libraries",
                    url=url, key=f"{name}@{version}", confidence="likely", cwe="CWE-1104", evidence=why,
                    description="New security bugs in it will never be fixed.",
                    fix=f"Move off {name} {version}."))
                break
    return findings


def inventory(run):
    items = detected(run)
    if not items:
        return []
    return [make_finding(
        "libraries.inventory", f"{len(items)} libraries and server versions detected", "info", "libraries", url=run["url"],
        evidence="\n".join(f"{name} {version} ({how})" for (name, version), (how, url) in sorted(items.items())),
        description="Everything netaudit could put a version on. Check these against a vulnerability database for anything not in netaudit's own list.",
        fix="Keep these up to date.")]
