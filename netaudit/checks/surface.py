import json
import re
from urllib.parse import urlparse, parse_qsl, urljoin

from ..finding import make_finding
from ..loader import all_records
from ..sites import same_site
from .dom import js_endpoints
from .html import parse_page

STATE_CHANGING_WORDS = ("delete", "remove", "logout", "signout", "destroy", "update", "edit", "approve", "transfer", "unsubscribe", "disable", "enable", "reset")
AUTH_WORDS = ("login", "signin", "sign-in", "logout", "register", "signup", "sign-up", "password", "reset", "forgot", "oauth", "authorize", "sso", "saml", "2fa", "mfa", "verify")
ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})$", re.I)


def template(url):
    """https://site/api/user/123?x=1 -> https://site/api/user/{id} (like netcap's api_routes)"""
    parsed = urlparse(url)
    parts = ["{id}" if ID_SEGMENT.match(p) else p for p in parsed.path.split("/")]
    return f"{parsed.scheme}://{parsed.netloc}{'/'.join(parts)}"


def auth_kind(headers):
    if "authorization" in headers:
        return "bearer" if headers["authorization"].lower().startswith("bearer") else "authorization"
    if "cookie" in headers:
        return "cookie"
    return "none"


def build_surface(run):
    """Everything a future active tester needs: each same-site endpoint and its inputs."""
    endpoints = {}

    def entry(method, url):
        key = f"{method} {template(url)}"
        if key not in endpoints:
            endpoints[key] = {"method": method, "url": template(url), "params": {"query": [], "form": [], "json": [], "headers": []},
                              "content_types": [], "statuses": [], "auth": [], "sources": [], "examples": []}
        return endpoints[key]

    def add(lst, value):
        if value is not None and value not in lst:
            lst.append(value)

    for page, rec in all_records(run):
        if not same_site(rec["url"], run["url"]) or rec["resource_type"] in ("image", "font", "stylesheet", "media"):
            continue
        e = entry(rec["method"], rec["url"])
        headers = rec["request_headers"] or {}
        for name, value in parse_qsl(urlparse(rec["url"]).query, keep_blank_values=True):
            add(e["params"]["query"], name)
        body = rec.get("post_data") or ""
        content_type = headers.get("content-type", "")
        if "x-www-form-urlencoded" in content_type:
            for name, value in parse_qsl(body, keep_blank_values=True):
                add(e["params"]["form"], name)
        elif "json" in content_type:
            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    for name in data:
                        add(e["params"]["json"], name)
            except ValueError:
                pass
        for name in headers:
            if name.startswith("x-") or name in ("authorization",):
                add(e["params"]["headers"], name)
        add(e["content_types"], (rec["response_headers"] or {}).get("content-type", "").split(";")[0] or None)
        add(e["statuses"], rec["status"])
        add(e["auth"], auth_kind(headers))
        add(e["sources"], "recorded")
        if len(e["examples"]) < 3:
            add(e["examples"], rec["url"])

    for page in run["pages"]:
        for form in parse_page(page).forms:
            action = urljoin(page["final_url"] or "", form.get("action") or "")
            if not action.startswith("http") or not same_site(action, run["url"]):
                continue
            e = entry(form["method"].upper(), action)
            for i in form["inputs"]:
                if i.get("name"):
                    add(e["params"]["form" if form["method"] == "post" else "query"], i["name"])
            add(e["sources"], "form")

    for route in run["api_routes"]:
        e = entry(route.get("method", "GET"), route["url"])
        add(e["sources"], "api_routes")
        for s in route.get("statuses") or []:
            add(e["statuses"], s)

    for route in run["routes"]:
        if not route.get("visited"):
            e = entry("GET", route["url"])
            add(e["sources"], "route (not visited)")

    for path in js_endpoints(run):
        e = entry("GET", urljoin(run["url"], path.replace("{", "").replace("}", "")))
        add(e["sources"], "javascript")

    websockets = sorted({ws["url"].split("?")[0] for page in run["pages"] for ws in page["websockets"]})
    return {"url": run["url"], "endpoints": sorted(endpoints.values(), key=lambda e: (e["url"], e["method"])), "websockets": websockets}


def surface(run):
    """build_surface() once per run, shared by the checks below and cli.py."""
    if "_surface" not in run:
        run["_surface"] = build_surface(run)
    return run["_surface"]


def summary(run):
    s = surface(run)
    endpoints = s["endpoints"]
    params = sum(len(p) for e in endpoints for p in e["params"].values())
    return [make_finding(
        "surface.summary", f"Attack surface: {len(endpoints)} endpoints, {params} inputs", "info", "surface", url=run["url"],
        evidence=f"{len(endpoints)} endpoints, {params} parameters, {len(s['websockets'])} websockets. Full list in surface.json",
        description="Every endpoint and input netaudit found. An active tester starts from this list.",
        fix="No fix needed, this is for testing.")]


def unvisited_routes(run):
    routes = [r["url"] for r in run["routes"] if not r.get("visited")]
    if not routes:
        return []
    return [make_finding(
        "surface.unvisited_routes", f"{len(routes)} routes netcap didn't visit", "info", "surface", url=run["url"],
        evidence="\n".join(routes[:40]),
        description="Skipped because of the page limit, robots.txt, or because they looked dangerous (logout, delete). Not audited.",
        fix="Crawl again with a higher limit, or test these by hand.")]


def state_changing_get(run):
    findings = []
    for e in surface(run)["endpoints"]:
        if e["method"] != "GET":
            continue
        path = urlparse(e["url"]).path.lower()
        words = [w for w in STATE_CHANGING_WORDS if re.search(rf"\b{w}\b", path)] + [n for n in e["params"]["query"] if n.lower() in ("action", "do", "cmd", "op")]
        if words:
            findings.append(make_finding(
                "surface.state_changing_get", "GET request that seems to change something", "medium", "surface", url=e["url"],
                key=e["url"], confidence="candidate", cwe="CWE-352", evidence=f"{', '.join(words)} in GET {e['url']}",
                description="GET requests don't get CSRF protection or SameSite=Lax blocking, so an <img> on any site can trigger them.",
                fix="Use POST (with a CSRF token) for anything that changes data."))
    return findings


def auth_endpoints(run):
    hits = []
    for e in surface(run)["endpoints"]:
        path = urlparse(e["url"]).path.lower()
        if path.endswith((".js", ".css", ".png", ".svg")):
            continue
        if any(re.search(rf"(?:^|[/_.-]){w}(?:$|[/_.-])", path) for w in AUTH_WORDS):
            hits.append(f"{e['method']} {e['url']}")
    if not hits:
        return []
    return [make_finding(
        "surface.auth_endpoints", f"{len(hits)} login/account endpoints", "info", "surface", url=run["url"],
        evidence="\n".join(hits[:30]),
        description="Login, signup and password reset are the most attacked parts of a site: test for user enumeration, rate limits, and reset token flaws.",
        fix="No fix needed, this is for testing.")]


def oauth(run):
    findings = []
    for page, rec in all_records(run):
        params = dict(parse_qsl(urlparse(rec["url"]).query))
        if "redirect_uri" not in params or "client_id" not in params:
            continue
        problems = []
        if "state" not in params:
            problems.append("no state parameter (login CSRF)")
        if params.get("response_type") in ("token", "id_token token"):
            problems.append("implicit flow: tokens go through the URL")
        if params.get("response_type") == "code" and "code_challenge" not in params:
            problems.append("no PKCE")
        findings.append(make_finding(
            "surface.oauth", "OAuth flow" + (": " + "; ".join(problems) if problems else ""), "medium" if problems else "info", "surface",
            url=rec["url"].split("?")[0], key=params.get("client_id", ""), confidence="candidate", cwe="CWE-352" if problems else None,
            evidence=f"redirect_uri={params['redirect_uri']}, response_type={params.get('response_type')}",
            description="Test whether redirect_uri can be changed to another host or path; a loose match leaks the code or token.",
            fix="Use the code flow with PKCE and state, and register exact redirect URIs."))
    return findings


def unauth_api(run):
    findings = []
    for e in surface(run)["endpoints"]:
        if e["auth"] == ["none"] and any("json" in c for c in e["content_types"]) and any(s and 200 <= s < 300 for s in e["statuses"]):
            findings.append(make_finding(
                "surface.unauth_api", "API answers without any credentials", "info", "surface", url=e["url"],
                key=f"{e['method']} {e['url']}", confidence="candidate", cwe="CWE-306",
                description="No cookie or Authorization header was sent and it still returned data. Fine for public data; check it returns nothing private.",
                fix="Require authentication for anything private."))
    return findings


def methods(run):
    found = sorted({e["method"] for e in surface(run)["endpoints"]} - {"GET", "POST", "HEAD", "OPTIONS"})
    if not found:
        return []
    return [make_finding(
        "surface.methods", f"API uses {', '.join(found)}", "info", "surface", url=run["url"],
        evidence="\n".join(f"{e['method']} {e['url']}" for e in surface(run)["endpoints"] if e["method"] in found)[:2000],
        description="Write methods are where access-control bugs hurt most. Test them as another user and without login.",
        fix="No fix needed, this is for testing.")]
