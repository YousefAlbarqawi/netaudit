import json
import re
from html import escape
from urllib.parse import urlparse, parse_qsl

from ..finding import make_finding
from ..loader import all_records, read_body
from ..sites import same_site

# Parameter names that often end up in a risky place on the server
RISKY_PARAMS = {
    "injection.sqli_params": (("id", "order", "orderby", "sort", "sortby", "filter", "where", "column", "table", "category", "cat", "q", "search"),
                              "SQL injection", "CWE-89", "Try ' and \" and SQL syntax in it and watch for errors or changed results."),
    "injection.path_traversal_params": (("file", "filename", "path", "page", "template", "include", "doc", "document", "folder", "dir", "load", "view", "lang"),
                                        "path traversal / file inclusion", "CWE-22", "Try ../../etc/passwd style values."),
    "injection.ssrf_params": (("url", "uri", "image", "img", "feed", "webhook", "callback_url", "proxy", "fetch", "link", "src", "endpoint", "host", "domain", "site"),
                              "SSRF", "CWE-918", "Point it at a server you control (or http://169.254.169.254/) and see if the server fetches it."),
    "injection.command_params": (("cmd", "exec", "command", "execute", "ping", "ip", "run", "process", "daemon"),
                                 "command injection", "CWE-78", "Try ;id and |sleep 5 style values."),
}

# Values that are too common to say anything when reflected
BORING = {"true", "false", "null", "none", "asc", "desc", "html", "json", "page", "list", "grid", "en", "us"}


def requests_with_params(run):
    """(page, rec, [(name, value), ...]) for same-site requests with query or form params."""
    for page, rec in all_records(run):
        if not same_site(rec["url"], run["url"]):
            continue
        params = parse_qsl(urlparse(rec["url"]).query)
        body = rec.get("post_data") or ""
        content_type = (rec["request_headers"] or {}).get("content-type", "")
        if "x-www-form-urlencoded" in content_type:
            params += parse_qsl(body)
        elif "json" in content_type:
            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    params += [(k, str(v)) for k, v in data.items() if not isinstance(v, (dict, list))]
            except ValueError:
                pass
        if params:
            yield page, rec, params


def endpoint(rec):
    parsed = urlparse(rec["url"])
    return f"{rec['method']} {parsed.path}"


def context_of(body, index):
    """Rough guess of where in the HTML a reflected value landed."""
    before = body[max(index - 300, 0):index]
    if before.rfind("<script") > before.rfind("</script"):
        return "script"
    if before.rfind("<") > before.rfind(">"):
        return "attribute"
    return "text"


def reflected_params(run):
    findings = []
    for page, rec, params in requests_with_params(run):
        if rec["resource_type"] not in ("document", "xhr", "fetch"):
            continue
        body = read_body(page, rec)
        if not body:
            continue
        for name, value in params:
            if len(value) < 4 or value.lower() in BORING or value.isdigit():
                continue
            index = body.find(value)
            if index == -1:
                continue
            context = context_of(body, index)
            special = any(c in value for c in "<>\"'")
            if special and escape(value) != value:
                findings.append(make_finding(
                    "injection.reflected_params", f"Parameter '{name}' comes back unescaped", "high", "injection",
                    url=rec["url"].split("?")[0], key=f"{endpoint(rec)} {name}", confidence="likely", cwe="CWE-79",
                    evidence=f"{name}={value[:80]} appears raw in the response ({context})",
                    description="Characters like < and \" in the input are returned as-is. That is reflected XSS unless something else (CSP, content type) stops it.",
                    fix="HTML-escape output for the context it's in."))
                continue
            severity = "medium" if context in ("script", "attribute") else "low"
            findings.append(make_finding(
                "injection.reflected_params", f"Parameter '{name}' is reflected in the page ({context})", severity, "injection",
                url=rec["url"].split("?")[0], key=f"{endpoint(rec)} {name}", confidence="candidate", cwe="CWE-79",
                evidence=f"{name}={value[:80]} -> …{body[max(index - 40, 0):index + len(value) + 40]}…",
                description=f"The value appears in the {context} part of the response. Test with <x\"'> to see if it gets escaped.",
                fix="HTML-escape output for the context it's in."))
    return findings


def make_param_check(check_id):
    names, bug, cwe, how = RISKY_PARAMS[check_id]

    def check(run):
        findings = []
        for page, rec, params in requests_with_params(run):
            for name, value in params:
                if name.lower() not in names:
                    continue
                if check_id != "injection.sqli_params" and value.isdigit():
                    continue  # page=2 is pagination, not a file
                if check_id == "injection.ssrf_params" and not re.match(r"(?:https?:)?//|[\w-]+\.[a-z]{2,}", value):
                    continue  # only interesting when it holds a URL or hostname
                findings.append(make_finding(
                    check_id, f"Parameter '{name}' is a {bug} candidate", "info", "injection",
                    url=rec["url"].split("?")[0], key=f"{endpoint(rec)} {name}", confidence="candidate", cwe=cwe,
                    evidence=f"{endpoint(rec)} {name}={value[:80]}",
                    description=f"Parameters named like this are often passed to code where {bug} happens. {how}",
                    fix="Validate the value against an allow-list on the server."))
        return findings
    check.__name__ = check_id.split(".")[1]
    return check


sqli_params = make_param_check("injection.sqli_params")
path_traversal_params = make_param_check("injection.path_traversal_params")
ssrf_params = make_param_check("injection.ssrf_params")
command_params = make_param_check("injection.command_params")


def template_markers(run):
    """{{7*7}}-style syntax shown raw on the page usually means client-side templates (AngularJS, Vue)."""
    findings = []
    for page, rec, params in requests_with_params(run):
        for name, value in params:
            if any(m in value for m in ("{{", "${", "<%=", "#{")):
                body = read_body(page, rec) or ""
                if value in body:
                    findings.append(make_finding(
                        "injection.template_markers", f"Template syntax in '{name}' is reflected", "medium", "injection",
                        url=rec["url"].split("?")[0], key=f"{endpoint(rec)} {name}", confidence="candidate", cwe="CWE-1336",
                        evidence=f"{name}={value[:80]}",
                        description="If a template engine evaluates this (server or AngularJS/Vue in the browser) it's template injection.",
                        fix="Never put user input into template source."))
    return findings


def jsonp(run):
    findings = []
    for page, rec, params in requests_with_params(run):
        for name, value in params:
            if name.lower() in ("callback", "cb", "jsonp", "jsoncallback") and re.match(r"^[\w.$]+$", value):
                body = (read_body(page, rec) or "").lstrip()
                if body.startswith(value + "(") or body.startswith("/**/" + value + "("):
                    findings.append(make_finding(
                        "injection.jsonp", "JSONP endpoint", "medium", "injection", url=rec["url"].split("?")[0],
                        key=f"{endpoint(rec)} {name}", confidence="likely", cwe="CWE-352",
                        evidence=f"{name}={value} -> {body[:80]}",
                        description="Any site can load this with <script> and read the data with the user's cookies. A free-form callback can also allow XSS or bypass CSP.",
                        fix="Replace JSONP with CORS, or restrict the callback name."))
    return findings


def graphql(run):
    findings = []
    for page, rec in all_records(run):
        if "graphql" not in rec["url"].lower() or not same_site(rec["url"], run["url"]):
            continue
        body = read_body(page, rec) or ""
        post = rec.get("post_data") or ""
        if "__schema" in post or '"__schema"' in body:
            findings.append(make_finding(
                "injection.graphql", "GraphQL introspection is on", "medium", "injection", url=rec["url"].split("?")[0],
                key="introspection", confidence="confirmed", cwe="CWE-200", evidence="__schema query answered",
                description="Anyone can download the whole API schema, including admin queries and mutations.",
                fix="Turn off introspection in production."))
        else:
            findings.append(make_finding(
                "injection.graphql", "GraphQL endpoint", "info", "injection", url=rec["url"].split("?")[0],
                key="endpoint", confidence="candidate",
                description="Test for introspection, missing field-level auth, batching and deep-query abuse.",
                fix="No fix needed, this is for testing."))
    return findings


def idor_ids(run):
    findings = []
    for route in run["api_routes"]:
        if "{id}" in route.get("url", "") and any(s and 200 <= s < 300 for s in route.get("statuses") or []):
            findings.append(make_finding(
                "injection.idor_ids", "API takes an object id in the path", "info", "injection", url=route["url"],
                key=f"{route['method']} {route['url']}", confidence="candidate", cwe="CWE-639",
                evidence="\n".join((route.get("examples") or [])[:3]),
                description="Change the id to another user's and see if you get their data (IDOR).",
                fix="Check on the server that the object belongs to the logged-in user."))
    for page, rec, params in requests_with_params(run):
        for name, value in params:
            if re.fullmatch(r"(?:user|account|order|invoice|customer|profile|doc|file)?_?id", name.lower()) and value.isdigit():
                findings.append(make_finding(
                    "injection.idor_ids", f"Numeric id in parameter '{name}'", "info", "injection",
                    url=rec["url"].split("?")[0], key=f"{endpoint(rec)} {name}", confidence="candidate", cwe="CWE-639",
                    evidence=f"{name}={value}",
                    description="Sequential ids are easy to guess. Try nearby numbers.",
                    fix="Check ownership on the server; consider random ids."))
    return findings


def mass_assignment(run):
    """The response holds fields like role/isAdmin that the request didn't send."""
    findings = []
    for page, rec, params in requests_with_params(run):
        if rec["method"] not in ("POST", "PUT", "PATCH"):
            continue
        body = read_body(page, rec) or ""
        sent = {name.lower() for name, value in params}
        for field in ("role", "isadmin", "is_admin", "admin", "permissions", "verified", "is_staff", "balance", "plan"):
            if field not in sent and re.search(rf'"{field}"\s*:', body, re.I):
                findings.append(make_finding(
                    "injection.mass_assignment", f"Update returns '{field}' you didn't send", "info", "injection",
                    url=rec["url"].split("?")[0], key=f"{endpoint(rec)} {field}", confidence="candidate", cwe="CWE-915",
                    evidence=f"sent {sorted(sent)[:10]}, response has {field}",
                    description=f"Try sending {field} in the same request; if the server saves it, users can give themselves rights.",
                    fix="Only accept an allow-list of fields on update."))
    return findings


def xml_endpoints(run):
    findings = []
    for page, rec in all_records(run):
        content_type = (rec["request_headers"] or {}).get("content-type", "")
        body = (rec.get("post_data") or "").lstrip()
        if "xml" in content_type or body.startswith("<?xml") or (body.startswith("<") and rec["method"] != "GET"):
            findings.append(make_finding(
                "injection.xml_endpoints", "Endpoint accepts XML", "info", "injection", url=rec["url"].split("?")[0],
                key=endpoint(rec), confidence="candidate", cwe="CWE-611", evidence=body[:120],
                description="XML parsers can be tricked into reading local files or calling internal servers (XXE).",
                fix="Turn off external entities and DTDs in the XML parser."))
    return findings


def deserialization(run):
    findings = []
    markers = {"rO0AB": "Java serialized object", "O:8:\"": "PHP object", "AAEAAAD/////": ".NET BinaryFormatter", "gASV": "Python pickle"}
    for page, rec in all_records(run):
        sent = (rec.get("post_data") or "") + " " + rec["url"]
        for marker, what in markers.items():
            if marker in sent:
                findings.append(make_finding(
                    "injection.deserialization", f"{what} sent by the browser", "medium", "injection",
                    url=rec["url"].split("?")[0], key=f"{endpoint(rec)} {what}", confidence="candidate", cwe="CWE-502",
                    evidence=f"'{marker}…' in request",
                    description="The server reads serialized objects the user can change. Unsafe deserialization often means remote code execution.",
                    fix="Use JSON instead, or sign the data and check the signature before reading it."))
        if "__VIEWSTATE=" in sent and "__VIEWSTATEGENERATOR" not in sent:
            findings.append(make_finding(
                "injection.deserialization", "ASP.NET ViewState may not be protected", "low", "injection",
                url=rec["url"].split("?")[0], key=f"{endpoint(rec)} viewstate", confidence="candidate", cwe="CWE-502",
                description="ViewState without MAC checking can be edited, and with a known machine key it leads to code execution.",
                fix="Make sure ViewState MAC is on and the machine key is secret."))
    return findings
