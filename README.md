# netaudit

Passive vulnerability analyzer for [netcap](../network%20capture) output. It reads a netcap run folder (a single capture or a crawl) and reports the security issues the captured data shows. **It never sends any traffic.**

Findings have a severity (`critical`, `high`, `medium`, `low`, `info`) and a confidence:
- `confirmed`: the data shows it directly
- `likely`: strong signal, small chance of a false positive
- `candidate`: only a hint. Needs an active test or a human to prove (e.g. injection, IDOR).

## Setup

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Usage

```
.venv/bin/python -m netaudit "../network capture/out/<run folder>"
    --out audits            # where reports go (audits/<run folder>/)
    --min-severity low      # hide findings below this
    --only headers          # run only these categories / check ids (comma list)
    --skip headers.missing  # skip these
```

Writes `findings.json` (see [FORMAT.md](FORMAT.md)) and `report.md`.

## Layout

| File | Job |
|---|---|
| `loader.py` | Reads a run folder into plain dicts (`run`, and one `page` per capture folder), plus helpers `main_document`, `read_body`, `read_html` |
| `finding.py` | `make_finding()` builds one finding; `merge_findings()` joins duplicates across pages |
| `checks/` | One module per group of checks; `checks/__init__.py` lists them all in `CHECKS` |
| `report.py` | Writes findings.json and report.md, prints the summary table |
| `cli.py` | The command line; runs every check, a crashing check is logged, not fatal |

## Adding a check

1. Write a function in `netaudit/checks/<group>.py` that takes the `run` dict and returns a list of findings:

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

2. Add it to `CHECKS` in `checks/__init__.py`:

```python
("cookies.no_secure", "cookies", cookies.cookies_without_secure),
```

## Roadmap

- [x] Foundation + security headers
- [ ] Info disclosure (versions in headers, stack traces, source maps)
- [ ] Cookies and JWTs
- [ ] CORS
- [ ] Transport / TLS / mixed content / redirects
- [ ] Secrets in bodies, storage, URLs, WebSockets, console
- [ ] Forms (CSRF, password over HTTP/GET)
- [ ] DOM XSS sinks, postMessage
- [ ] Vulnerable JS libraries
- [ ] Third-party scripts / SRI
- [ ] Attack-surface map (`surface.json`) for a future active tester
