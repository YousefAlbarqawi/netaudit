# netaudit

netaudit reads a folder that [netcap](../network%20capture) saved and looks through it for security problems. Missing security headers, weak cookies, leaked secrets, risky scripts, anything the recorded traffic can show. It works on a single capture or a whole crawl.

It never sends a single request to the site. Everything it knows comes from what netcap already recorded, so it's safe to run on any capture you have. That also means some bugs can't be proven from recorded traffic alone (SQL injection for example), so netaudit tells you how sure it is about every finding.

The report is written for someone learning to find and understand web vulnerabilities, not for the developer who has to fix them. Every finding says, in plain words, what's wrong, how attackers use it, how to check it yourself (read-only, on sites you're allowed to test), and where to read more. The developer's fix is still there, folded away at the end of each finding.

## Install

This tool was built and tested on Python 3.14.6 i haven't tested it on older versions.

```bash
cd "network audit"
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Give it a run folder from netcap:

```bash
python -m netaudit "../network capture/out/books.toscrape.com-20261213-211518"
```

It prints a plain-English verdict, then a table of the problems it found with what an attacker could do with each. Info notes are only counted here, you'll find them at the end of `report.md`:

```
⚠️ No critical problems, but 13 weaker spots that make attacks easier.
...table of problems with an "Attacker could…" column...
+ 9 info notes in report.md
13 problems (9 medium, 4 low, 9 info) from 163 checks
Open report.md for how each works, how to check it, and links to read more.
Done in 2.9s -> audits/books.toscrape.com-20261213-211518
```

### Options

| Flag | What it does |
|---|---|
| `--out DIR` | Where reports go. Default is `audits` |
| `--min-severity LEVEL` | Hide findings below this level: `critical`, `high`, `medium`, `low` or `info` (default, shows everything) |
| `--only LIST` | Only run these checks. Give a group like `headers` or one check like `headers.missing`, separated by commas |
| `--skip LIST` | Run everything except these, same format as `--only` |

For example, only the serious header problems:

```bash
python -m netaudit "../network capture/out/httpbin.org-20261213-211937" --only headers --min-severity medium
```

## What you get

Each audit gets a folder named after the netcap run it read, for example `audits/books.toscrape.com-20261213-211518/`:

```
findings.json     every finding, for other tools to read
report.md         the findings written for a learner: what's wrong in plain words, how attackers use it, how to check it yourself, links to read more, and (folded) how the owner fixes it
surface.json      every endpoint and parameter netaudit found, for a future active tester
```

Every field in `findings.json` and `surface.json` is explained in [FORMAT.md](FORMAT.md).

Each finding has a **severity** (`critical`, `high`, `medium`, `low`, `info`) and a **confidence**:

| Confidence | What it means |
|---|---|
| `confirmed` | The data shows it directly, like a cookie with no `Secure` flag |
| `likely` | A strong sign, with a small chance of being wrong |
| `candidate` | Only a hint. You need to test it yourself, or wait for an active tester tool, to know if it's real |

If the same problem shows up on 200 pages of a crawl you get one finding that says it was seen 200 times, with a few example URLs, instead of 200 copies.

## How the code is laid out

```
loader.py      reads a run folder into plain dicts: the run, and one page per capture folder
finding.py     make_finding() builds one finding, merge_findings() joins duplicates across pages
checks/        the actual checks, one file per group (headers.py, cookies.py, ...)
  html.py      parse_page() pulls the forms, scripts, links and comments out of a page
  patterns.py  what secrets and personal data look like, find_secrets() and find_pii()
  jwt_tools.py find_jwts() and decode_jwt()
playbook.py    the learner's view of every check: plain words, how attackers use it, how to check it, docs
report.py      writes findings.json and report.md (joining in playbook.py) and prints the table
cli.py         the command line, runs every check
tests/         fake captures and the tests that run on them
```

If one check crashes the rest still run. The error shows up at the bottom of `report.md` so you know a check didn't finish.

## Adding a check

A check is just a function that takes the run and returns a list of findings. Put it in a file in `netaudit/checks/`:

```python
from ..finding import make_finding


def my_check(run):
    findings = []
    for page in run["pages"]:
        for cookie in page["cookies"]:
            if cookie["name"] != "debug":
                continue
            findings.append(make_finding(
                "example.my_check", "Debug cookie is set", "low", "example",
                url=page["url"], key=cookie["name"],
                evidence=f"{cookie['name']} on {cookie['domain']}", fix="Remove the debug cookie."))
    return findings
```

Then add one line to `CHECKS` in `checks/__init__.py` so netaudit runs it. Use the same id in both places, the tests fail if they don't match:

```python
("example.my_check", "example", example.my_check),
```

Finally, add a matching entry to `PLAYBOOK` in `netaudit/playbook.py`, keyed by the same id, so the finding gets its plain-words explanation, attacker's view, verify steps and doc links. A test (`test_every_check_has_a_playbook_entry`) fails until you do. Use `E(plain, impact, why, verify, docs)`; put `{url}` in a verify step where the example URL should go. For a check that reports different issues under different `key` values (like `headers.missing`), you can add `(id, key)` entries that override the plain `id` one.

`loader.py` has helpers so checks don't have to deal with files: `main_document(page)` gives you the page's own HTML request, `read_body(page, record)` gives you a response body as text, and `read_html(page)` gives you the final page HTML.

For a whole crawl, `all_records(run)` gives you every request once (crawls load the same scripts on every page) and `text_bodies(run)` gives you every body you can read. If your evidence has a secret in it, wrap it in `mask()` from `finding.py` so the report only shows the start.

## What's checked

163 checks in 19 groups. You can give `--only` and `--skip` a group name or a check name.

| Group | What it looks for | Checks |
|---|---|---|
| `headers` | Missing or weak security headers | `missing`, `csp_weak`, `csp_report_only`, `csp_meta_only`, `hsts_weak`, `xfo_invalid`, `xss_protection`, `referrer_unsafe`, `coop_coep_corp`, `duplicate_conflict`, `cache_sensitive`, `content_type_missing`, `nosniff_on_assets`, `json_as_html` |
| `cookies` | Cookie flags and what's inside cookies | `no_secure`, `no_httponly`, `samesite_none`, `samesite_missing_session`, `long_lived_session`, `broad_domain`, `prefix_misuse`, `readable_data`, `sensitive_value`, `set_over_http`, `third_party_tracking`, `too_many`, `session_in_url` |
| `jwt` | Login tokens (JWTs), wherever they turn up | `alg_none`, `weak_alg`, `no_exp`, `long_exp`, `expired_accepted`, `sensitive_claims`, `in_storage`, `in_url`, `kid_jku` |
| `https` | Plain HTTP, mixed content, TLS and certificates | `plain_http`, `no_http_to_https`, `https_to_http_redirect`, `mixed_content`, `form_to_http`, `ws_plain`, `old_tls`, `cert_dates`, `self_signed`, `nav_error_cert`, `hsts_preload_missing`, `unusual_hosts` |
| `cors` | CORS headers that trust too much | `reflected_origin`, `wildcard_credentials`, `null_origin`, `wildcard_sensitive`, `http_origin_trusted`, `broad_methods_headers`, `vary_missing`, `expose_sensitive` |
| `redirects` | Open redirects and tokens passed through redirects | `open_redirect_param`, `open_redirect_observed`, `long_chain`, `token_in_redirect` |
| `secrets` | API keys, tokens and passwords (25 patterns) | `in_body`, `in_storage`, `in_url`, `in_request_headers`, `basic_auth_http`, `in_post_data`, `in_websocket`, `in_console`, `in_referer` |
| `leaks` | Things the site gives away about itself: versions, errors, files | `version_header`, `debug_header`, `internal_ip`, `stack_trace`, `debug_page`, `sql_error`, `source_map`, `file_paths`, `html_comments`, `directory_listing`, `sensitive_files`, `error_status`, `verbose_api`, `pii`, `robots_paths` |
| `storage` | localStorage / sessionStorage | `sensitive_keys`, `pii`, `large_objects`, `third_party_origins` |
| `console` | Browser console messages | `errors`, `csp_violations`, `cors_errors`, `deprecated_apis`, `sensitive_logging` |
| `websockets` | WebSocket URLs and messages | `cross_site`, `auth_in_url`, `verbose_errors`, `inventory` |
| `forms` | Login, CSRF and upload forms | `no_csrf`, `csrf_in_get`, `password_get`, `password_http`, `post_password_http`, `password_autocomplete`, `offsite_action`, `file_upload`, `hidden_sensitive`, `login_no_https_hsts`, `no_captcha_login`, `method_override` |
| `content` | Other things in the page HTML | `charset_missing`, `meta_refresh_offsite`, `base_tag`, `dangling_markup`, `autofill_hidden`, `default_pages`, `admin_panels`, `service_worker`, `manifest_cache` |
| `thirdparty` | Scripts, iframes and data from other sites | `no_sri`, `dangerous_cdn`, `dead_domain`, `bucket_takeover`, `trackers`, `data_to_third_party`, `iframes`, `inventory` |
| `libraries` | Old JavaScript libraries and server software | `vulnerable`, `eol`, `inventory` |
| `dom` | DOM XSS and other risky JavaScript | `source_to_sink`, `postmessage`, `open_redirect_js`, `prototype_pollution`, `eval_usage`, `storage_sensitive_write`, `target_blank`, `inline_handlers`, `client_side_auth`, `debug_flags`, `hidden_endpoints` |
| `injection` | Hints for injection bugs. All `candidate`, you need to test them | `reflected_params`, `sqli_params`, `path_traversal_params`, `ssrf_params`, `command_params`, `template_markers`, `jsonp`, `graphql`, `idor_ids`, `mass_assignment`, `xml_endpoints`, `deserialization` |
| `surface` | Every place you could send input, also saved in full as `surface.json` | `summary`, `unvisited_routes`, `state_changing_get`, `auth_endpoints`, `oauth`, `unauth_api`, `methods` |
| `meta` | Notes about the capture itself | `no_bodies`, `nav_failed`, `session`, `failed_requests` |

For example `--only cookies,jwt` or `--skip injection,meta` or `--only dom.source_to_sink`.

The list of vulnerable library versions (`VULNERABLE` in `checks/libraries.py`) and what secrets look like (`checks/patterns.py`) are kept by hand. The library list was last checked against the [retire.js](https://github.com/RetireJS/retire.js) database in December 2026. Add to both as new problems come out.

## Tests

The tests run every check on three fake captures in `tests/`. One is full of planted problems and every one of them has to be found. One is a well set up site that shouldn't get anything medium or worse. The last one is empty, just to make sure nothing crashes.

```bash
pip install -r requirements-dev.txt
python -m pytest tests/
```

The fake captures are made by `tests/make_fixture.py`. If you change it, run `python tests/make_fixture.py` to make them again. When you add a check, plant the problem it looks for in the fixture and add it to `EXPECTED` in `tests/test_checks.py`.

## Things to know

netaudit can only see what netcap recorded. If netcap ran without `--bodies` there are no response bodies to scan, so checks that look inside JavaScript and API responses will find less. Crawl with `--bodies` when you're looking for vulnerabilities.

A clean report doesn't mean the site is safe. Logic bugs, broken access control and most injection bugs only show up when you actually send test requests.

The run folders netaudit reads contain real cookies and tokens, and the reports can quote them as evidence. Treat `audits/` like you treat `out/`: don't commit it or share it. The `.gitignore` already skips it.

## Built with

[Typer](https://typer.tiangolo.com/) for the command line and [Rich](https://rich.readthedocs.io/) for the terminal output.
