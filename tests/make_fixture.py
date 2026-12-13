"""Builds the fake netcap captures the tests run on.

    python tests/make_fixture.py

writes three run folders next to this file:
  fixture-run/  a page full of planted problems (one per check we test)
  clean-run/    a well-configured page that should give no medium+ findings
  empty-run/    a capture with nothing in it, to make sure nothing crashes
"""
import base64
import json
import shutil
import time
from pathlib import Path

HERE = Path(__file__).parent
NOW = 1797185929.0  # fixed time so the fixture never changes
STARTED_AT = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(NOW))


def b64(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


NONE_JWT = b64({"alg": "none"}) + "." + b64({"sub": "1", "email": "a@victim.io", "role": "admin"}) + "."


def rec(url, rtype="document", status=200, rh=None, qh=None, body=None, method="GET", post=None,
        tls=None, failure=None, chain=None):
    """One records.json entry with every field netcap writes."""
    return {
        "method": method, "url": url, "host": url.split("/")[2].split(":")[0], "start": NOW,
        "resource_type": rtype, "request_headers": qh or {}, "post_data": post,
        "status": status, "response_headers": (rh or {}) if status else None,
        "server_ip": "1.2.3.4", "server_port": 443, "tls": tls, "failure": failure,
        "finished": failure is None, "redirected_from": None, "redirect_chain": chain,
        "redirected": False, "body_path": body, "body_sha256": None, "body_size": 10,
        "body_err": None, "bytes": 10,
    }


def write_run(name, url, records, html="", cookies=(), storage=(), websockets=(), console=(), bodies=None, options=None):
    run = HERE / name
    shutil.rmtree(run, ignore_errors=True)
    (run / "bodies").mkdir(parents=True)
    for path, text in (bodies or {}).items():
        (run / path).write_text(text)
    if html:
        (run / "page.html").write_text(html)
    files = {"records.json": records, "cookies.json": list(cookies), "storage.json": list(storage),
             "websockets.json": list(websockets), "console.json": list(console),
             "frames.json": [{"url": url, "name": "", "parent_url": None}]}
    for filename, data in files.items():
        (run / filename).write_text(json.dumps(data, indent=1))
    meta = {"format_version": 1, "url": url, "final_url": url, "started_at": STARTED_AT, "nav_error": None,
            "kind": "capture", "options": options or {"bodies": True, "session": False}}
    (run / "meta.json").write_text(json.dumps(meta, indent=1))


# ---- fixture-run: planted problems --------------------------------------

BAD_HTML = """<html><head><title>Admin Dashboard</title><base href="https://evil.example/">
<script src="https://cdn.other.com/lib.js"></script>
<script src="https://raw.githubusercontent.com/x/y/main/a.js"></script>
<script>var q = location.hash; document.getElementById('x').innerHTML = q;
window.addEventListener('message', function(e){ eval(e.data) });
localStorage.setItem('access_token', 'x'); var cfg = {apiKey: "AKIAABCDEFGHIJKLMNOP"};
fetch('/api/admin/users');</script></head><body>
<!-- TODO: remove the admin password before launch -->
<form method="get" action="/login"><input type="text" name="user"><input type="password" name="pw"></form>
<form method="post" action="/transfer"><input type="hidden" name="price" value="10"><input name="to"></form>
<form method="post" action="/upload" enctype="multipart/form-data"><input type="file" name="f"></form>
<a href="https://other.site/" target="_blank">x</a>
<iframe src="https://widgets.other.com/w"></iframe>
<p>Hello <x"'>search</p>
</body></html>"""

OLD_TLS = {"protocol": "TLS 1.0", "issuer": "site.test", "subject": "site.test",
           "valid_from": NOW - 999999, "valid_to": NOW - 100}


def make_bad():
    url = "https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/"
    records = [
        rec(url, body="bodies/doc", tls=OLD_TLS,
            rh={"content-type": "text/html", "server": "Apache/2.2.15", "x-powered-by": "PHP/5.6.40",
                "set-cookie": "sessionid=abc; Path=/", "access-control-allow-origin": "https://evil.example",
                "access-control-allow-credentials": "true", "x-debug-token": "abc",
                "strict-transport-security": "max-age=0",
                "content-security-policy": "script-src 'self' 'unsafe-inline' *"},
            qh={"origin": "https://evil.example", "cookie": "sessionid=abc"}),
        rec("https://site.test/error?id=1'", status=500, rh={"content-type": "text/html"}, body="bodies/err"),
        rec("https://site.test/api/users/42", rtype="fetch", body="bodies/api",
            rh={"content-type": "application/json", "access-control-allow-origin": "null"},
            qh={"authorization": "Bearer " + NONE_JWT}),
        rec("https://site.test/static/jquery.js", rtype="script", rh={"content-type": "application/javascript"}, body="bodies/jq"),
        rec("http://site.test/login", method="POST", post="user=a&password=hunter2", rh={"content-type": "text/html"}),
        rec("http://site.test/admin", qh={"authorization": "Basic dXNlcjpwYXNz"}, rh={"content-type": "text/html"}),
        rec("https://site.test/.env", rh={"content-type": "text/plain"}),
        rec("https://site.test/account/delete?id=5", rh={"content-type": "text/html"}),
        rec("https://site.test/img.png?token=abcdef123456", rtype="image", rh={"content-type": "image/png"}),
        rec("https://gone.example/x.js", rtype="script", status=None, failure="net::ERR_NAME_NOT_RESOLVED"),
        rec("http://cdn.other.com/a.js", rtype="script", rh={"content-type": "application/javascript"}),
        rec("http://site.test/r", rh={"content-type": "text/html", "set-cookie": "a=1\nb=2"},
            chain=["https://site.test/a", "http://site.test/r"]),
    ]
    bodies = {
        "bodies/doc": BAD_HTML,
        "bodies/err": "Traceback (most recent call last):\n  File \"/var/www/app/views.py\", line 3\n"
                      "You have an error in your SQL syntax",
        "bodies/api": json.dumps({"id": 1, "password_hash": "x", "role": "user"}),
        "bodies/jq": "/*! jQuery v1.12.4 | (c) jQuery Foundation */",
    }
    cookies = [
        {"name": "sessionid", "value": "abc", "domain": ".site.test", "path": "/", "expires": -1,
         "httpOnly": False, "secure": False, "sameSite": "None"},
        {"name": "jwt", "value": NONE_JWT, "domain": "site.test", "path": "/", "expires": -1,
         "httpOnly": True, "secure": True, "sameSite": "Lax"},
        {"name": "prefs", "value": b64({"theme": "dark", "role": "admin"}), "domain": "site.test", "path": "/",
         "expires": -1, "httpOnly": True, "secure": True, "sameSite": "Lax"},
        {"name": "inside_banner", "value": "1", "domain": "site.test", "path": "/", "expires": NOW + 90 * 86400,
         "httpOnly": True, "secure": True, "sameSite": "Lax"},
    ]
    storage = [{"origin": "https://site.test", "local": {"auth_token": NONE_JWT, "api_secret": "zz9-secret-value-123"}, "session": {}}]
    websockets = [{"url": "ws://site.test/socket?token=abcdefgh12345", "opened": NOW, "closed": None, "error": None,
                   "frames": [{"time": NOW, "direction": "received", "type": "text",
                               "data": "{\"type\":\"err\",\"msg\":\"Traceback (most recent call last)\"}"}]}]
    console = [
        {"kind": "pageerror", "time": NOW, "type": "TypeError", "text": "x is undefined", "stack": "at /home/dev/app/src/a.js:1"},
        {"kind": "console", "time": NOW, "type": "log", "text": "token: abc123secret", "url": None, "line": None, "column": None},
        {"kind": "console", "time": NOW, "type": "error", "url": None, "line": None, "column": None,
         "text": "Mixed Content: The page at 'https://site.test/' was loaded over HTTPS, but requested an insecure "
                 "script 'http://cdn.other.com/a.js'. This request has been blocked."},
    ]
    write_run("fixture-run", url, records, BAD_HTML, cookies, storage, websockets, console, bodies,
              options={"bodies": True, "session": True})


# ---- clean-run: a well set-up page --------------------------------------

GOOD_HEADERS = {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'",
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
    "cross-origin-opener-policy": "same-origin",
    "cache-control": "no-store",
}
GOOD_HTML = """<html><head><meta charset="utf-8"><title>Welcome</title>
<script src="/static/app.js"></script></head><body>
<form method="post" action="/contact"><input type="hidden" name="csrf_token" value="r4nd0m"><input name="msg"></form>
<p>Hello</p></body></html>"""


def make_clean():
    url = "https://good.test/"
    good_tls = {"protocol": "TLS 1.3", "issuer": "R11", "subject": "good.test", "valid_from": NOW - 86400, "valid_to": NOW + 60 * 86400}
    records = [
        rec(url, rh=GOOD_HEADERS, body="bodies/doc", tls=good_tls),
        rec("https://good.test/static/app.js", rtype="script", body="bodies/app", tls=good_tls,
            rh={"content-type": "application/javascript", "x-content-type-options": "nosniff"}),
    ]
    bodies = {"bodies/doc": GOOD_HTML, "bodies/app": "document.querySelector('p').textContent = 'hi';"}
    cookies = [{"name": "session", "value": "Zm9vYmFyYmF6cXV4", "domain": "good.test", "path": "/", "expires": -1,
                "httpOnly": True, "secure": True, "sameSite": "Lax"}]
    write_run("clean-run", url, records, GOOD_HTML, cookies, bodies=bodies)


def make_empty():
    write_run("empty-run", "https://empty.test/", [])


if __name__ == "__main__":
    make_bad()
    make_clean()
    make_empty()
    print("wrote fixture-run, clean-run, empty-run in", HERE)
