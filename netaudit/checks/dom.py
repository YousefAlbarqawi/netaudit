import re
from urllib.parse import urljoin

from ..finding import make_finding
from ..loader import all_records, read_body
from ..sites import same_site
from .html import parse_page

SOURCES = r"(?:location\.(?:hash|search|href|pathname)|document\.(?:URL|documentURI|referrer|cookie|baseURI)|window\.name|URLSearchParams|\.getParameter\(|event\.data|e\.data|msg\.data)"
SINKS = {
    "innerHTML": r"\.innerHTML\s*[+]?=",
    "outerHTML": r"\.outerHTML\s*[+]?=",
    "document.write": r"document\.write(?:ln)?\(",
    "insertAdjacentHTML": r"\.insertAdjacentHTML\(",
    "eval": r"\beval\(",
    "new Function": r"new Function\(",
    "setTimeout string": r"set(?:Timeout|Interval)\(\s*['\"`]",
    "jQuery html": r"\.(?:html|append|prepend)\(\s*[^)\s]",
    "jQuery selector": r"\$\(\s*(?:location|window\.location|document\.location)",
    "srcdoc": r"\.srcdoc\s*=",
    "location assignment": r"(?:window\.|document\.)?location(?:\.href)?\s*=(?!=)",
    "v-html": r"v-html=",
    "dangerouslySetInnerHTML": r"dangerouslySetInnerHTML",
}
SINK_RE = {name: re.compile(rx) for name, rx in SINKS.items()}
SOURCE_RE = re.compile(SOURCES)
WINDOW = 200  # characters around a sink we look in for a source


def scripts(run):
    """(url, code) for same-site JavaScript files and inline <script> blocks."""
    for page, rec in all_records(run):
        if rec["resource_type"] == "script" and same_site(rec["url"], run["url"]):
            code = read_body(page, rec)
            if code:
                yield rec["url"], code
    for page in run["pages"]:
        for s in parse_page(page).scripts:
            if s.get("text", "").strip() and not s.get("src"):
                yield page["final_url"], s["text"]


def snippet(code, start, end):
    return code[max(start - 80, 0):end + 80].replace("\n", " ").strip()


def source_to_sink(run):
    findings = []
    for url, code in scripts(run):
        for name, rx in SINK_RE.items():
            for m in rx.finditer(code):
                around = code[max(m.start() - WINDOW, 0):m.end() + WINDOW]
                source = SOURCE_RE.search(around)
                if not source:
                    continue
                findings.append(make_finding(
                    "dom.source_to_sink", f"URL data may reach {name} (DOM XSS)", "medium", "dom", url=url,
                    key=f"{url} {name} {source.group(0)}", confidence="candidate", cwe="CWE-79",
                    evidence=snippet(code, m.start(), m.end()),
                    description=f"{source.group(0)} (attacker-controlled) is used close to {name}. If it flows in without escaping, a crafted link runs script on this site. Read the code or test with a payload in the URL.",
                    fix="Use textContent / safe DOM APIs, or sanitize with DOMPurify."))
                break  # one per sink type per script is enough
    return findings


def postmessage_handlers(run):
    findings = []
    for url, code in scripts(run):
        # window message events; port.onmessage (MessageChannel) is internal and fine
        for m in re.finditer(r"addEventListener\(\s*['\"]message['\"]|(?<!port\d\.)(?<!port\.)\bonmessage\s*=", code):
            handler = code[m.start():m.start() + 600]
            if ".origin" not in handler:
                findings.append(make_finding(
                    "dom.postmessage", "Message listener doesn't check origin", "medium", "dom", url=url,
                    key=f"no origin check {url} {m.start() // 1000}", confidence="candidate", cwe="CWE-346",
                    evidence=snippet(code, m.start(), m.end() + 150),
                    description="Any site that opens or frames this page can send it messages. If the handler acts on them, that's XSS or data theft.",
                    fix="Check event.origin against an exact allow-list first."))
        for m in re.finditer(r"\.postMessage\([^;]{0,200},\s*['\"]\*['\"]", code):
            findings.append(make_finding(
                "dom.postmessage", "postMessage sent to any origin ('*')", "low", "dom", url=url,
                key=f"sent to * {url} {m.start() // 1000}", confidence="candidate", cwe="CWE-201",
                evidence=snippet(code, m.start(), m.end()),
                description="Whatever page is in that window gets the data, even if it navigated to an attacker's site.",
                fix="Give the exact target origin instead of '*'."))
    return findings


def open_redirect_js(run):
    findings = []
    rx = re.compile(r"location(?:\.href)?\s*=\s*[^;\n]{0,120}(?:getParameter|URLSearchParams|location\.(?:search|hash)|[?&](?:next|url|redirect|return)=)")
    for url, code in scripts(run):
        m = rx.search(code)
        if m:
            findings.append(make_finding(
                "dom.open_redirect_js", "JavaScript redirects to a URL parameter", "medium", "dom", url=url,
                confidence="candidate", cwe="CWE-601", evidence=snippet(code, m.start(), m.end()),
                description="If the parameter isn't checked, links on this site can send users anywhere, including javascript: URLs (XSS).",
                fix="Only allow relative paths starting with a single /."))
    return findings


def prototype_pollution(run):
    findings = []
    rx = re.compile(r"__proto__|constructor\s*\[\s*['\"]prototype|\[\s*['\"]__proto__")
    for url, code in scripts(run):
        m = rx.search(code)
        if m and SOURCE_RE.search(code):
            findings.append(make_finding(
                "dom.prototype_pollution", "Code touches __proto__ and reads the URL", "low", "dom", url=url,
                confidence="candidate", cwe="CWE-1321", evidence=snippet(code, m.start(), m.end()),
                description="Query-string parsers or deep-merge helpers can let ?__proto__[x]=y change every object, sometimes leading to XSS.",
                fix="Test with ?__proto__[test]=1 and check Object.prototype.test in the console."))
    return findings


def eval_usage(run):
    findings = []
    for url, code in scripts(run):
        count = len(re.findall(r"\beval\(|new Function\(", code))
        if count:
            findings.append(make_finding(
                "dom.eval_usage", "Script uses eval / new Function", "info", "dom", url=url,
                evidence=f"{count} uses",
                description="Turns strings into code. Also stops you from using a strict CSP without 'unsafe-eval'.",
                fix="Replace with JSON.parse or normal functions where possible."))
    return findings


def storage_sensitive_write(run):
    findings = []
    rx = re.compile(r"(?:localStorage|sessionStorage)\.setItem\(\s*['\"]([^'\"]*(?:token|auth|jwt|session|password|secret)[^'\"]*)['\"]", re.I)
    for url, code in scripts(run):
        for m in rx.finditer(code):
            findings.append(make_finding(
                "dom.storage_sensitive_write", f"Script stores '{m.group(1)}' in browser storage", "low", "dom", url=url,
                key=m.group(1), confidence="likely", cwe="CWE-922", evidence=snippet(code, m.start(), m.end()),
                description="Anything in localStorage can be stolen by an XSS bug.",
                fix="Keep tokens in HttpOnly cookies."))
    return findings


def target_blank(run):
    findings = []
    for page in run["pages"]:
        for a in parse_page(page).anchors:
            href = urljoin(page["final_url"] or "", a.get("href", ""))
            rel = a.get("rel", "").lower()
            if a.get("target") == "_blank" and href.startswith("http") and not same_site(href, run["url"]) and "noopener" not in rel and "noreferrer" not in rel:
                findings.append(make_finding(
                    "dom.target_blank", "Link opens another site without noopener", "low", "dom", url=page["final_url"],
                    key=href, cwe="CWE-1022", evidence=f"<a href=\"{href}\" target=_blank>",
                    description="Old browsers give the new tab control over this page (window.opener), so it can redirect it to a phishing page. Modern browsers default to noopener.",
                    fix="Add rel=\"noopener noreferrer\"."))
    return findings


def inline_handlers(run):
    findings = []
    for page in run["pages"]:
        count = parse_page(page).handlers
        if count >= 5:
            findings.append(make_finding(
                "dom.inline_handlers", "Many inline event handlers", "info", "dom", url=page["final_url"],
                evidence=f"{count} on*= attributes",
                description="Inline handlers (onclick=...) force the CSP to allow 'unsafe-inline', which weakens XSS protection.",
                fix="Move handlers into script files with addEventListener."))
    return findings


def client_side_auth(run):
    findings = []
    rx = re.compile(r"(?:isAdmin|is_admin|isSuperuser|role\s*===?\s*['\"]admin['\"]|user\.role|hasRole\(|permissions\.includes\()")
    for url, code in scripts(run):
        m = rx.search(code)
        if m:
            findings.append(make_finding(
                "dom.client_side_auth", "Permission checks in browser code", "info", "dom", url=url,
                confidence="candidate", cwe="CWE-602", evidence=snippet(code, m.start(), m.end()),
                description="Hiding buttons in the browser is fine, but the server must check too. Try calling the hidden actions directly.",
                fix="Enforce every permission on the server."))
    return findings


def debug_flags(run):
    findings = []
    rx = re.compile(r"(?:debug\s*:\s*true|NODE_ENV\s*[:=]\s*['\"]development|__REDUX_DEVTOOLS_EXTENSION__\b(?!_COMPOSE)|enableDebug|devtools\s*:\s*true)")
    for url, code in scripts(run):
        m = rx.search(code)
        if m:
            findings.append(make_finding(
                "dom.debug_flags", "Debug setting in production JavaScript", "low", "dom", url=url,
                key=m.group(0), confidence="candidate", cwe="CWE-489", evidence=snippet(code, m.start(), m.end()),
                description="Debug builds expose more detail and sometimes hidden features or state.",
                fix="Ship a production build."))
    return findings


PATH_IN_JS = re.compile(r"['\"`](/(?:api|v\d|admin|internal|graphql|rest|private|debug|manage|user|account)[\w/{}.:-]*)['\"`]")


def js_endpoints(run):
    """API paths written in the JavaScript that the capture never saw being called.
    {path: script it was found in}. surface.py uses this too."""
    seen = {rec["url"].split("?")[0] for page in run["pages"] for rec in page["records"]}
    found = {}
    for url, code in scripts(run):
        for m in PATH_IN_JS.finditer(code):
            path = m.group(1)
            if not any(s.endswith(path) for s in seen):
                found.setdefault(path, url)
    return found


def hidden_endpoints(run):
    found = js_endpoints(run)
    if not found:
        return []
    return [make_finding(
        "dom.hidden_endpoints", f"{len(found)} API paths in JavaScript that weren't called", "info", "dom", url=run["url"],
        confidence="candidate", evidence="\n".join(sorted(found)[:60]),
        description="These routes exist in the code but the capture never hit them: admin features, old APIs, or things behind roles. Good targets for access-control tests.",
        fix="No fix needed, this is for testing.")]
