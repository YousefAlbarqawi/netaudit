import json
import re
from urllib.parse import urlparse

from ..finding import make_finding, mask
from ..loader import all_records, text_bodies, read_body
from ..sites import same_site
from .html import parse_page
from .patterns import find_pii

VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
                   "x-drupal-cache", "x-drupal-dynamic-cache", "x-varnish", "via", "x-runtime-version")
DEBUG_HEADERS = ("x-debug", "x-debug-token", "x-debug-token-link", "x-runtime", "x-backend-server", "x-backend",
                 "x-upstream", "x-served-by", "x-server-name", "x-host", "x-real-server", "x-amzn-requestid",
                 "x-cache-debug", "x-application-context")

STACK_TRACES = {
    "Python": r"Traceback \(most recent call last\)",
    "Java": r"(?:Exception in thread|\tat (?:java|javax|org|com)\.[\w.$]+\()",
    "PHP": r"(?:(?:Fatal error|Warning|Parse error|Notice)</b>?:.{0,200} on line|Stack trace:\s*#0)",
    ".NET": r"(?:Server Error in '/' Application|System\.\w+Exception|   at System\.)",
    "Node.js": r"at (?:Object\.|Module\.|Function\.)?[\w.<>]+ \((?:/|[A-Z]:\\)[^)]+\.js:\d+:\d+\)",
    "Ruby": r"\.rb:\d+:in `",
    "Go": r"goroutine \d+ \[running\]",
}

DEBUG_PAGES = {
    "Django debug page": r"You're seeing this error because you have <code>DEBUG = True</code>",
    "Werkzeug debugger": r"(?:Werkzeug Debugger|The debugger caught an exception)",
    "Laravel/Ignition error page": r"(?:Ignition|Whoops! There was an error|laravel_session.*Exception)",
    "Rails error page": r"Action Controller: Exception caught",
    "Symfony profiler": r"(?:sf-toolbar|Symfony Profiler)",
    "ASP.NET yellow page": r"Stack Trace:</b>",
    "Spring Whitelabel error": r"Whitelabel Error Page",
    "phpinfo()": r"<title>phpinfo\(\)</title>",
}

SQL_ERRORS = {
    "MySQL": r"(?:You have an error in your SQL syntax|mysql_fetch|mysqli_|SQLSTATE\[)",
    "PostgreSQL": r"(?:PG::\w+Error|pg_query\(\)|syntax error at or near)",
    "Oracle": r"\bORA-\d{5}\b",
    "SQL Server": r"(?:Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|SqlException)",
    "SQLite": r"(?:SQLITE_ERROR|sqlite3\.OperationalError|SQLiteException)",
}

FILE_PATHS = r"(?:/var/www/|/home/\w+/|/usr/local/lib/python|/opt/\w+/|/srv/\w+|[A-Z]:\\(?:inetpub|Users|Program Files|xampp|wamp))[\w./\\-]*"
INTERNAL_IP = r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
INTERNAL_HOST = r"\b[\w-]+(?:\.[\w-]+)*\.(?:internal|local|corp|lan|intranet)\b"

SENSITIVE_FILES = {
    "/.env": "high", "/.git/": "high", "/.svn/": "high", "/.hg/": "high", "/.DS_Store": "low",
    ".bak": "medium", ".old": "medium", ".backup": "medium", ".sql": "high", ".swp": "medium", "~": "low",
    "/phpinfo.php": "medium", "/server-status": "medium", "/server-info": "medium",
    "/swagger": "info", "/openapi.json": "info", "/api-docs": "info", "/v2/api-docs": "info",
    "/actuator": "medium", "/actuator/env": "high", "/actuator/heapdump": "high",
    "/web.config": "high", "/wp-config.php": "high", "/config.json": "medium", "/.htaccess": "medium",
    "/debug": "medium", "/console": "medium", "/elmah.axd": "high", "/trace.axd": "high",
}

COMMENT_WORDS = ("todo", "fixme", "hack", "password", "passwd", "secret", "admin", "debug", "test", "internal", "api key", "apikey", "remove")
VERBOSE_KEYS = ("password", "passwd", "password_hash", "hash", "salt", "secret", "private_key", "ssn", "stack", "stacktrace", "trace", "debug", "internal", "sql", "query")


def compile_all(table):
    return {name: re.compile(rx) for name, rx in table.items()}


STACK_RE = compile_all(STACK_TRACES)
DEBUG_RE = compile_all(DEBUG_PAGES)
SQL_RE = compile_all(SQL_ERRORS)


def snippet(text, match, width=80):
    start = max(match.start() - width // 2, 0)
    return text[start:match.end() + width // 2].replace("\n", " ").strip()


def version_header(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"] or {}
        if not same_site(rec["url"], run["url"]):
            continue
        for name in VERSION_HEADERS:
            value = headers.get(name, "")
            if re.search(r"\d", value):
                findings.append(make_finding(
                    "leaks.version_header", f"Software version in {name} header", "low", "leaks", url=rec["url"],
                    key=f"{name}: {value}", cwe="CWE-200", evidence=f"{name}: {value}",
                    description="Telling everyone the exact version makes it easy to look up known bugs for it.",
                    fix=f"Remove {name} or strip the version number."))
    return findings


def debug_header(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"] or {}
        if not same_site(rec["url"], run["url"]):
            continue
        for name in headers:
            if name in DEBUG_HEADERS or name.startswith("x-debug"):
                findings.append(make_finding(
                    "leaks.debug_header", f"Debug/backend header {name}", "low" if name.startswith("x-debug") else "info", "leaks",
                    url=rec["url"], key=name, cwe="CWE-200", evidence=f"{name}: {headers[name][:120]}",
                    description="Shows internal details (backend servers, timing, debug tokens) that help attackers map the system.",
                    fix="Strip internal headers at the proxy."))
    return findings


def internal_addresses(run):
    findings = []
    for page, rec in all_records(run):
        for name, value in (rec["response_headers"] or {}).items():
            for rx in (INTERNAL_IP, INTERNAL_HOST):
                m = re.search(rx, value)
                if m:
                    findings.append(make_finding(
                        "leaks.internal_ip", "Internal address in a response header", "low", "leaks", url=rec["url"],
                        key=m.group(0), confidence="likely", cwe="CWE-200", evidence=f"{name}: {value[:150]}",
                        description="Reveals the internal network layout, useful for SSRF and pivoting.",
                        fix="Don't echo internal hostnames or IPs in responses."))
    for page, rec, text in text_bodies(run):
        if rec and not same_site(rec["url"], run["url"]):
            continue
        m = re.search(INTERNAL_IP, text)
        if m:
            findings.append(make_finding(
                "leaks.internal_ip", "Internal IP address in a response", "low", "leaks",
                url=rec["url"] if rec else page["final_url"], key=m.group(0), confidence="candidate", cwe="CWE-200",
                evidence=snippet(text, m),
                description="A private IP in page content can reveal internal infrastructure (or just be a version number lookalike).",
                fix="Don't put internal addresses in responses."))
    return findings


def body_patterns(run, table, check_id, title, severity, confidence, cwe, description, fix):
    """Shared loop: every (name, regex) in `table` against every same-site body."""
    findings = []
    for page, rec, text in text_bodies(run):
        if rec and not same_site(rec["url"], run["url"]):
            continue
        for name, rx in table.items():
            m = rx.search(text)
            if m:
                findings.append(make_finding(
                    check_id, title.format(name=name), severity, "leaks", url=rec["url"] if rec else page["final_url"],
                    key=name, confidence=confidence, cwe=cwe, evidence=snippet(text, m, 200),
                    description=description, fix=fix))
    return findings


def stack_trace(run):
    findings = body_patterns(
        run, STACK_RE, "leaks.stack_trace", "{name} stack trace in a response", "medium", "likely", "CWE-209",
        "Error details show file paths, library versions and code structure.",
        "Show a generic error page in production and log details on the server.")
    for page in run["pages"]:
        for entry in page["console"]:
            stack = entry.get("stack") or ""
            m = re.search(FILE_PATHS, stack)
            if entry.get("kind") == "pageerror" and m:
                findings.append(make_finding(
                    "leaks.stack_trace", "Server file path in a JavaScript error", "low", "leaks", url=page["final_url"],
                    key="pageerror path", confidence="likely", cwe="CWE-209", evidence=stack[:300],
                    description="The JavaScript bundle includes paths from the build machine or server.",
                    fix="Build with production settings that strip file paths."))
    return findings


def debug_page(run):
    return body_patterns(
        run, DEBUG_RE, "leaks.debug_page", "{name} exposed", "high", "confirmed", "CWE-489",
        "The app runs in debug mode in production. Debug pages show settings, secrets and sometimes allow running code.",
        "Turn debug mode off in production.")


def sql_error(run):
    return body_patterns(
        run, SQL_RE, "leaks.sql_error", "{name} database error in a response", "high", "likely", "CWE-209",
        "Raw database errors leak query structure and are often a sign of SQL injection. Test the parameters on this URL.",
        "Catch database errors, show a generic message, and use parameterized queries.")


def source_map(run):
    findings = []
    for page, rec in all_records(run):
        headers = rec["response_headers"] or {}
        if rec["url"].split("?")[0].endswith(".map") and rec["status"] == 200:
            findings.append(make_finding(
                "leaks.source_map", "Source map is downloadable", "low", "leaks", url=rec["url"], cwe="CWE-540",
                evidence=rec["url"],
                description="Source maps give back the original, unminified source code with comments.",
                fix="Don't deploy .map files to production, or restrict them."))
        elif rec["resource_type"] == "script" and same_site(rec["url"], run["url"]):
            body = read_body(page, rec) or ""
            if "sourceMappingURL=" in body[-500:] or "sourcemap" in headers or "x-sourcemap" in headers:
                findings.append(make_finding(
                    "leaks.source_map", "Script points to a source map", "info", "leaks", url=rec["url"],
                    confidence="candidate", cwe="CWE-540", evidence="sourceMappingURL in script",
                    description="If the .map file is online it exposes the original source code.",
                    fix="Check whether the .map file is reachable; don't deploy it to production."))
    return findings


def file_paths(run):
    rx = {"server path": re.compile(FILE_PATHS)}
    return body_patterns(
        run, rx, "leaks.file_paths", "Server file path in a response", "low", "likely", "CWE-200",
        "Reveals where the app lives on the server and sometimes the OS and user names.",
        "Remove absolute paths from output.")


def html_comments(run):
    findings = []
    for page in run["pages"]:
        for comment in parse_page(page).comments:
            # Commented-out markup is common; only look at the text, not tags and URLs in it
            text = re.sub(r"<[^>]*>", " ", comment).lower()
            words = [w for w in COMMENT_WORDS if re.search(rf"\b{w}\b", text)]
            if words and len(comment) > 10:
                findings.append(make_finding(
                    "leaks.html_comments", "Interesting HTML comment", "info", "leaks", url=page["final_url"],
                    key=comment.strip()[:60], confidence="candidate", cwe="CWE-615",
                    evidence=comment.strip()[:300],
                    description=f"Comments are sent to every visitor. This one mentions: {', '.join(words)}.",
                    fix="Strip comments from production HTML."))
    return findings


def directory_listing(run):
    rx = {"listing": re.compile(r"<title>(?:Index of /|Directory listing for)")}
    return body_patterns(
        run, rx, "leaks.directory_listing", "Directory listing turned on", "medium", "confirmed", "CWE-548",
        "Anyone can browse every file in this folder, including backups and config.",
        "Turn off directory listing (autoindex off / Options -Indexes).")


def sensitive_files(run):
    findings = []
    for page, rec in all_records(run):
        if rec["status"] != 200 or not same_site(rec["url"], run["url"]):
            continue
        path = urlparse(rec["url"]).path
        if path.endswith((".css", ".js", ".png", ".svg", ".woff", ".woff2", ".ico", ".jpg", ".gif")):
            continue  # assets of a docs page are not the docs page itself
        for marker, severity in SENSITIVE_FILES.items():
            hit = path.endswith(marker) if marker.startswith(".") or marker == "~" else marker in path
            if hit:
                findings.append(make_finding(
                    "leaks.sensitive_files", f"Sensitive file reachable ({marker})", severity, "leaks", url=rec["url"],
                    key=marker, confidence="likely", cwe="CWE-538", evidence=f"{rec['url']} -> 200",
                    description="This kind of file usually holds source code, config, credentials or internal details.",
                    fix="Remove it from the web root or block it on the server."))
                break
    return findings


def error_status(run):
    findings = []
    for page, rec in all_records(run):
        if rec["status"] and rec["status"] >= 500 and same_site(rec["url"], run["url"]):
            findings.append(make_finding(
                "leaks.error_status", f"Server error {rec['status']}", "info", "leaks", url=rec["url"],
                key=str(rec["status"]), confidence="candidate", evidence=f"{rec['method']} {rec['url']} -> {rec['status']}",
                description="The server crashed on a normal request. Crashes often point at missing input checks worth testing.",
                fix="Look at the server logs for this request."))
    return findings


def walk_keys(data, found):
    if isinstance(data, dict):
        for k, v in data.items():
            if str(k).lower() in VERBOSE_KEYS:
                found.add(str(k))
            walk_keys(v, found)
    elif isinstance(data, list):
        for v in data[:50]:
            walk_keys(v, found)


def verbose_api(run):
    findings = []
    for page, rec, text in text_bodies(run):
        if not rec or rec["resource_type"] not in ("xhr", "fetch") or not same_site(rec["url"], run["url"]):
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        found = set()
        walk_keys(data, found)
        if found:
            findings.append(make_finding(
                "leaks.verbose_api", "API response has sensitive-looking fields", "medium", "leaks",
                url=rec["url"].split("?")[0], key=",".join(sorted(found)), confidence="likely", cwe="CWE-213",
                evidence=f"fields: {sorted(found)}",
                description="APIs often return whole database rows; the page may not show these fields but anyone can read them.",
                fix="Return only the fields the page needs."))
    return findings


def personal_data(run):
    """Emails become one inventory finding; cards, SSNs and IBANs are reported."""
    findings = []
    emails = set()
    for page, rec, text in text_bodies(run):
        if rec and not same_site(rec["url"], run["url"]):
            continue
        url = rec["url"] if rec else page["final_url"]
        for kind, value in find_pii(text):
            if kind == "email":
                emails.add(value.lower())
                continue
            findings.append(make_finding(
                "leaks.pii", f"Possible {kind} in a response", "medium", "leaks", url=url,
                key=f"{kind} {mask(value, 4)}", confidence="candidate", cwe="CWE-359", evidence=mask(value, 4),
                description="Personal or payment data in a response can leak through caches, logs or other users.",
                fix="Don't return this data, or mask it (show only the last 4 digits)."))
    if emails:
        findings.append(make_finding(
            "leaks.email_addresses", f"{len(emails)} email addresses in responses", "info", "leaks", url=run["url"],
            evidence=", ".join(sorted(emails)[:20]),
            description="Addresses are useful for phishing and password-spraying. Fine if they're meant to be public.",
            fix="Check none of these are private user addresses."))
    return findings


def robots_paths(run):
    findings = []
    for page, rec in all_records(run):
        if not rec["url"].endswith("/robots.txt"):
            continue
        body = read_body(page, rec) or ""
        hidden = [line.split(":", 1)[1].strip() for line in body.splitlines() if line.lower().startswith("disallow:")]
        interesting = [p for p in hidden if any(w in p.lower() for w in ("admin", "backup", "private", "internal", "secret", "config", "api", "test", "dev", "old"))]
        if interesting:
            findings.append(make_finding(
                "leaks.robots_paths", "robots.txt lists interesting paths", "info", "leaks", url=rec["url"],
                evidence="\n".join(interesting[:20]),
                description="robots.txt is public, so 'hidden' paths in it are a map for attackers.",
                fix="Protect these paths with authentication instead of hiding them."))
    return findings
