import re

from ..finding import make_finding
from .patterns import find_pii

DEPRECATED = ("deprecated", "will be removed", "is no longer supported")


def messages(run):
    for page in run["pages"]:
        for entry in page["console"]:
            yield page, entry, (entry.get("text") or "")


def js_errors(run):
    findings = []
    for page, entry, text in messages(run):
        if entry.get("kind") == "pageerror":
            findings.append(make_finding(
                "console.errors", "Uncaught JavaScript error", "info", "console", url=page["final_url"],
                key=text[:80], confidence="candidate", evidence=f"{entry.get('type')}: {text[:300]}",
                description="A crash can mean a security feature (validation, sanitizing, CSRF setup) didn't run on this page.",
                fix="Fix the error; check what code was skipped."))
    return findings


def csp_violations(run):
    findings = []
    for page, entry, text in messages(run):
        if "Content Security Policy" in text or "Content-Security-Policy" in text:
            directive = re.search(r'directive:? "([^"]+)"', text)
            findings.append(make_finding(
                "console.csp_violations", "CSP blocked something", "info", "console", url=page["final_url"],
                key=directive.group(1) if directive else text[:60], evidence=text[:300],
                description="The CSP stopped a resource. Either the policy is too strict for the site, or it just blocked something unexpected (an injection?).",
                fix="Check whether the blocked resource is legit; adjust the policy or remove the resource."))
    return findings


def cors_errors(run):
    findings = []
    for page, entry, text in messages(run):
        if "CORS policy" in text or "Access-Control-Allow-Origin" in text:
            findings.append(make_finding(
                "console.cors_errors", "Request blocked by CORS", "info", "console", url=page["final_url"],
                key=text[:80], evidence=text[:300],
                description="The page called an API that didn't allow it. Shows which cross-origin APIs the site relies on.",
                fix="Make sure the fix isn't to allow every origin."))
    return findings


def deprecated_apis(run):
    findings = []
    for page, entry, text in messages(run):
        if entry.get("type") in ("warning", "error") and any(w in text.lower() for w in DEPRECATED):
            findings.append(make_finding(
                "console.deprecated_apis", "Deprecated browser feature used", "info", "console", url=page["final_url"],
                key=text[:80], evidence=text[:300],
                description="Old APIs (sync XHR, document.domain, unload) often go along with old, unmaintained code.",
                fix="Replace the deprecated API."))
    return findings


def sensitive_logging(run):
    findings = []
    for page, entry, text in messages(run):
        if entry.get("kind") != "console":
            continue
        # "token: abc" or "password=..." - a bare word inside a URL doesn't count
        reasons = re.findall(r"(?i)\b(token|password|authorization|bearer|secret)\b\s*[:=]", text)
        reasons = [r.lower() for r in reasons]
        reasons += [kind for kind, value in find_pii(text)]
        if reasons:
            findings.append(make_finding(
                "console.sensitive_logging", "Sensitive-looking data logged to the console", "low", "console",
                url=page["final_url"], key=",".join(sorted(set(reasons))), confidence="candidate", cwe="CWE-532",
                evidence=text[:200],
                description="Debug logging left in production can print tokens or user data, visible to browser extensions and anyone at the screen.",
                fix="Remove console logging of user data in production builds."))
    return findings
