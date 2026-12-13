# netaudit

netaudit reads a folder that [netcap](../network%20capture) saved and looks through it for security problems. Missing security headers, weak cookies, leaked secrets, risky scripts, anything the recorded traffic can show. It works on a single capture or a whole crawl.

It never sends a single request to the site. Everything it knows comes from what netcap already recorded, so it's safe to run on any capture you have. That also means some bugs can't be proven from recorded traffic alone (SQL injection for example), so netaudit tells you how sure it is about every finding.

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

It prints a table of everything it found and where it saved the report:

```
5 findings (2 medium, 2 low, 1 info) from 1 checks
Done in 0.2s -> audits/books.toscrape.com-20261213-211518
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
report.md         the same findings written out for people, with evidence and how to fix each one
```

Every field in `findings.json` is explained in [FORMAT.md](FORMAT.md).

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
checks/        the actual checks, one file per group (headers.py, ...)
report.py      writes findings.json and report.md and prints the table
cli.py         the command line, runs every check
```

If one check crashes the rest still run. The error shows up at the bottom of `report.md` so you know a check didn't finish.

## Adding a check

A check is just a function that takes the run and returns a list of findings. Put it in a file in `netaudit/checks/`:

```python
from ..finding import make_finding


def cookies_without_secure(run):
    findings = []
    for page in run["pages"]:
        for cookie in page["cookies"]:
            if cookie["secure"]:
                continue
            findings.append(make_finding(
                "cookies.no_secure", "Cookie without Secure flag", "medium", "cookies",
                url=page["url"], key=cookie["name"], cwe="CWE-614",
                evidence=f"{cookie['name']} on {cookie['domain']}", fix="Set the Secure flag."))
    return findings
```

Then add one line to `CHECKS` in `checks/__init__.py` so netaudit runs it:

```python
("cookies.no_secure", "cookies", cookies.cookies_without_secure),
```

`loader.py` has helpers so checks don't have to deal with files: `main_document(page)` gives you the page's own HTML request, `read_body(page, record)` gives you a response body as text, and `read_html(page)` gives you the final page HTML.

## What's checked so far

- [x] Missing security headers (CSP, HSTS, clickjacking, nosniff, Referrer-Policy, Permissions-Policy)
- [ ] Information leaks (versions in headers, stack traces, source maps)
- [ ] Cookies and JWTs
- [ ] CORS
- [ ] HTTPS problems (plain http, mixed content, old TLS, bad redirects)
- [ ] Secrets in responses, storage, URLs, WebSockets and the console
- [ ] Forms (missing CSRF tokens, passwords sent over http or GET)
- [ ] DOM XSS sinks and postMessage
- [ ] Old JavaScript libraries with known vulnerabilities
- [ ] Third-party scripts without integrity checks
- [ ] A map of the attack surface (endpoints, parameters) for a future active tester

## Things to know

netaudit can only see what netcap recorded. If netcap ran without `--bodies` there are no response bodies to scan, so checks that look inside JavaScript and API responses will find less. Crawl with `--bodies` when you're looking for vulnerabilities.

A clean report doesn't mean the site is safe. Logic bugs, broken access control and most injection bugs only show up when you actually send test requests.

The run folders netaudit reads contain real cookies and tokens, and the reports can quote them as evidence. Treat `audits/` like you treat `out/`: don't commit it or share it. The `.gitignore` already skips it.

## Built with

[Typer](https://typer.tiangolo.com/) for the command line and [Rich](https://rich.readthedocs.io/) for the terminal output.
