import re
from urllib.parse import urlparse, parse_qsl

from ..finding import make_finding, mask
from ..sites import same_site
from .leaks import STACK_RE, SQL_RE

TOKEN_PARAMS = ("token", "access_token", "auth", "key", "apikey", "jwt", "session", "sid", "password")


def sockets(run):
    for page in run["pages"]:
        for ws in page["websockets"]:
            yield page, ws


def cross_site(run):
    findings = []
    for page, ws in sockets(run):
        if not same_site(ws["url"], run["url"]):
            findings.append(make_finding(
                "websockets.cross_site", "WebSocket to another site", "info", "websockets", url=page["final_url"],
                key=urlparse(ws["url"]).hostname, evidence=ws["url"],
                description="Messages (maybe user data) go to a third party.",
                fix="Check this service is expected."))
    return findings


def auth_in_url(run):
    findings = []
    for page, ws in sockets(run):
        for name, value in parse_qsl(urlparse(ws["url"]).query):
            if name.lower() in TOKEN_PARAMS and len(value) >= 8:
                findings.append(make_finding(
                    "websockets.auth_in_url", "Token in WebSocket URL", "medium", "websockets",
                    url=ws["url"].split("?")[0], key=name, cwe="CWE-598", evidence=f"{name}={mask(value)}",
                    description="Socket URLs are logged by servers and proxies.",
                    fix="Authenticate with a cookie or in the first message instead."))
    return findings


def verbose_errors(run):
    findings = []
    for page, ws in sockets(run):
        for frame in ws.get("frames") or []:
            if frame.get("direction") != "received" or frame.get("type") != "text":
                continue
            data = frame.get("data") or ""
            for name, rx in list(STACK_RE.items()) + list(SQL_RE.items()):
                if rx.search(data):
                    findings.append(make_finding(
                        "websockets.verbose_errors", f"{name} error in a WebSocket message", "medium", "websockets",
                        url=ws["url"], key=name, confidence="likely", cwe="CWE-209", evidence=data[:300],
                        description="The socket server sends raw errors to the browser.",
                        fix="Send generic errors to clients."))
    return findings


def inventory(run):
    findings = []
    for page, ws in sockets(run):
        frames = ws.get("frames") or []
        types = set()
        for frame in frames:
            m = re.search(r'"(?:type|event|action|op|cmd)"\s*:\s*"([^"]{1,40})"', frame.get("data") or "")
            if m:
                types.add(f"{frame.get('direction')}:{m.group(1)}")
        findings.append(make_finding(
            "websockets.inventory", "WebSocket in use", "info", "websockets", url=ws["url"].split("?")[0],
            evidence=f"{len(frames)} frames; message types: {', '.join(sorted(types)[:30]) or 'unknown'}",
            description="WebSocket messages are an API too: test them for missing auth and injection like any other endpoint.",
            fix="No fix needed, this is for testing."))
    return findings
