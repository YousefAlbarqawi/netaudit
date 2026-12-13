from urllib.parse import urljoin, urlparse, parse_qsl

from ..finding import make_finding
from ..loader import all_records, main_document, read_html
from ..sites import same_site
from .html import parse_page

CSRF_WORDS = ("csrf", "xsrf", "token", "authenticity", "nonce", "__requestverificationtoken", "_wpnonce", "state")
CAPTCHA_WORDS = ("captcha", "recaptcha", "hcaptcha", "turnstile", "cf-turnstile")
TAMPER_NAMES = ("price", "amount", "total", "cost", "discount", "role", "admin", "is_admin", "isadmin", "user_id",
                "userid", "uid", "account_id", "owner", "permission", "level", "group", "plan", "credit", "balance")


def page_forms(run):
    """(page, form, absolute action URL) for every form on every page."""
    for page in run["pages"]:
        for form in parse_page(page).forms:
            action = urljoin(page["final_url"] or "", form.get("action") or "")
            yield page, form, action


def input_types(form):
    return [i.get("type", "text").lower() for i in form["inputs"]]


def input_names(form):
    return [i.get("name", "").lower() for i in form["inputs"]]


def has_password(form):
    return "password" in input_types(form)


def form_key(page, form, action):
    return f"{urlparse(action).path} {form['method']}"


def no_csrf(run):
    findings = []
    for page, form, action in page_forms(run):
        if form["method"] != "post":
            continue
        hidden = [i.get("name", "").lower() for i in form["inputs"] if i.get("type", "").lower() == "hidden"]
        if any(w in name for name in hidden for w in CSRF_WORDS):
            continue
        findings.append(make_finding(
            "forms.no_csrf", "POST form without a CSRF token", "medium", "forms", url=page["final_url"],
            key=form_key(page, form, action), confidence="candidate", cwe="CWE-352",
            evidence=f"<form method=post action=\"{form.get('action', '')}\"> fields: {input_names(form)}",
            description="Another site could submit this form in the user's name. The site may protect it another way (SameSite cookies, a header), so test it.",
            fix="Add a random per-session token to the form and check it on the server."))
    return findings


def csrf_in_get(run):
    findings = []
    for page, rec in all_records(run):
        if rec["method"] != "GET":
            continue
        for name, value in parse_qsl(urlparse(rec["url"]).query):
            if any(w in name.lower() for w in ("csrf", "xsrf", "authenticity")):
                findings.append(make_finding(
                    "forms.csrf_in_get", "CSRF token in a URL", "low", "forms", url=rec["url"].split("?")[0],
                    key=name, cwe="CWE-598", evidence=f"{name}=…",
                    description="Tokens in URLs leak through Referer and logs, so an attacker may get a valid one.",
                    fix="Send CSRF tokens in POST bodies or headers."))
    return findings


def password_get(run):
    findings = []
    for page, form, action in page_forms(run):
        if has_password(form) and form["method"] == "get":
            findings.append(make_finding(
                "forms.password_get", "Password form uses GET", "high", "forms", url=page["final_url"],
                key=form_key(page, form, action), cwe="CWE-598", evidence=f"<form method=get action=\"{form.get('action', '')}\"> with a password field",
                description="The password ends up in the URL: browser history, server logs and Referer headers.",
                fix="Use method=post."))
    return findings


def password_http(run):
    findings = []
    for page, form, action in page_forms(run):
        if has_password(form) and (action.startswith("http://") or (page["final_url"] or "").startswith("http://")):
            findings.append(make_finding(
                "forms.password_http", "Password form over plain HTTP", "high", "forms", url=page["final_url"],
                key=form_key(page, form, action), cwe="CWE-319", evidence=f"page {page['final_url']}, action {action}",
                description="Anyone on the network can read the password, or change the page to steal it.",
                fix="Serve the page and the form action over HTTPS."))
    return findings


def post_password_http(run):
    findings = []
    for page, rec in all_records(run):
        body = (rec.get("post_data") or "").lower()
        if rec["url"].startswith("http://") and ("password" in body or "passwd" in body or "pwd=" in body):
            findings.append(make_finding(
                "forms.post_password_http", "Password was sent over plain HTTP", "high", "forms", url=rec["url"],
                cwe="CWE-319", evidence=f"{rec['method']} {rec['url']} with a password field in the body",
                description="netcap recorded a password being sent unencrypted.",
                fix="Serve login over HTTPS only."))
    return findings


def password_autocomplete(run):
    findings = []
    for page, form, action in page_forms(run):
        for i in form["inputs"]:
            if i.get("type", "").lower() == "password" and i.get("autocomplete", "") not in ("off", "new-password", "current-password"):
                findings.append(make_finding(
                    "forms.password_autocomplete", "Password field without autocomplete hint", "info", "forms",
                    url=page["final_url"], key=form_key(page, form, action),
                    description="Without a hint, password managers can save or fill the wrong field. Minor, mostly about shared computers.",
                    fix="Use autocomplete=current-password or new-password."))
    return findings


def offsite_action(run):
    findings = []
    for page, form, action in page_forms(run):
        if action.startswith("http") and not same_site(action, run["url"]):
            findings.append(make_finding(
                "forms.offsite_action", "Form sends data to another site", "medium" if has_password(form) else "low", "forms",
                url=page["final_url"], key=action, cwe="CWE-201", evidence=f"action={action}, fields: {input_names(form)}",
                description="What the user types goes straight to a third party.",
                fix="Check this third party is expected."))
    return findings


def file_upload(run):
    findings = []
    for page, form, action in page_forms(run):
        if "file" in input_types(form):
            findings.append(make_finding(
                "forms.file_upload", "File upload form", "info", "forms", url=page["final_url"],
                key=form_key(page, form, action), confidence="candidate", cwe="CWE-434",
                evidence=f"action={action}",
                description="Uploads are a classic way in: test file types, sizes, names (../), and where the file can be opened from.",
                fix="Check type on the server, rename files, store them off the web root or on another domain."))
    return findings


def hidden_sensitive(run):
    findings = []
    for page, form, action in page_forms(run):
        for i in form["inputs"]:
            name = i.get("name", "").lower()
            if i.get("type", "").lower() == "hidden" and name in TAMPER_NAMES:
                findings.append(make_finding(
                    "forms.hidden_sensitive", f"Hidden field '{name}' the server may trust", "medium", "forms",
                    url=page["final_url"], key=f"{form_key(page, form, action)} {name}", confidence="candidate", cwe="CWE-472",
                    evidence=f"<input type=hidden name={name} value={i.get('value', '')[:30]!r}>",
                    description="Hidden fields can be edited in the browser. If the server uses this value (a price, a role) the user can change it.",
                    fix="Work this value out on the server instead of reading it from the form."))
    return findings


def login_without_hsts(run):
    findings = []
    for page, form, action in page_forms(run):
        if not has_password(form):
            continue
        doc = main_document(page)
        headers = (doc or {}).get("response_headers") or {}
        if (page["final_url"] or "").startswith("https://") and "strict-transport-security" not in headers:
            findings.append(make_finding(
                "forms.login_no_https_hsts", "Login page without HSTS", "medium", "forms", url=page["final_url"],
                cwe="CWE-319",
                description="An attacker on the network can downgrade the first visit to HTTP and steal the password.",
                fix="Send Strict-Transport-Security on the whole site."))
    return findings


def no_captcha_login(run):
    findings = []
    for page, form, action in page_forms(run):
        if not has_password(form):
            continue
        html = read_html(page).lower()
        if not any(w in html for w in CAPTCHA_WORDS):
            findings.append(make_finding(
                "forms.no_captcha_login", "Login form without a CAPTCHA", "info", "forms", url=page["final_url"],
                key=form_key(page, form, action), confidence="candidate", cwe="CWE-307",
                description="Nothing on the page slows down password guessing. The server may still rate-limit, so test it.",
                fix="Rate-limit logins per account and IP, and add a CAPTCHA after a few failures."))
    return findings


def method_override(run):
    findings = []
    for page, form, action in page_forms(run):
        if any(n in ("_method", "x-http-method-override") for n in input_names(form)):
            findings.append(make_finding(
                "forms.method_override", "Form uses method override (_method)", "info", "forms", url=page["final_url"],
                key=form_key(page, form, action), confidence="candidate",
                description="The server turns POSTs into PUT/DELETE. Check if a GET with _method also works (CSRF through links).",
                fix="Only accept overrides on POST."))
    return findings
