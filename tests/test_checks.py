"""Run with:  python -m pytest tests/

The fake captures are built by tests/make_fixture.py (run automatically below
if they're missing). Each planted problem in fixture-run must be found, and the
well-configured clean-run must stay quiet.
"""
from pathlib import Path

import pytest

from netaudit.checks import CHECKS
from netaudit.cli import run_checks
from netaudit.finding import merge_findings, is_at_least
from netaudit.loader import load_run

HERE = Path(__file__).parent

# planted problem -> check id that must report it
EXPECTED = {
    "unescaped <x\"'> in ?q=": "injection.reflected_params",
    "alg:none JWT": "jwt.alg_none",
    "JWT in localStorage": "jwt.in_storage",
    "AWS key in inline script": "secrets.in_body",
    "Basic auth over http": "secrets.basic_auth_http",
    "password form with GET": "forms.password_get",
    "password POSTed over http": "forms.post_password_http",
    "hidden price field": "forms.hidden_sensitive",
    "SQL error page": "leaks.sql_error",
    "Python traceback": "leaks.stack_trace",
    "/.env reachable": "leaks.sensitive_files",
    "Apache/2.2.15 header": "leaks.version_header",
    "expired certificate": "https.cert_dates",
    "TLS 1.0": "https.old_tls",
    "script over http": "https.mixed_content",
    "https -> http redirect": "https.https_to_http_redirect",
    "ws:// socket": "https.ws_plain",
    "CORS trusts evil.example": "cors.reflected_origin",
    "CORS null": "cors.null_origin",
    "HSTS max-age=0": "headers.hsts_weak",
    "CSP unsafe-inline": "headers.csp_weak",
    "session cookie not Secure": "cookies.no_secure",
    "session cookie not HttpOnly": "cookies.no_httponly",
    "role in cookie": "cookies.sensitive_value",
    "two cookies set over http": "cookies.set_over_http",
    "jQuery 1.12.4": "libraries.vulnerable",
    "location.hash into innerHTML": "dom.source_to_sink",
    "message listener without origin": "dom.postmessage",
    "script from raw.githubusercontent": "thirdparty.dangerous_cdn",
    "script from unresolvable domain": "thirdparty.dead_domain",
    "GET /account/delete": "surface.state_changing_get",
}


@pytest.fixture(scope="session", autouse=True)
def fixtures():
    if not (HERE / "fixture-run" / "meta.json").exists():
        import make_fixture  # tests/ is on sys.path when pytest runs from the project folder
        make_fixture.make_bad()
        make_fixture.make_clean()
        make_fixture.make_empty()


def audit(name):
    run = load_run(HERE / name)
    findings, errors, checks_run = run_checks(run, None, None)
    return merge_findings(findings), errors


@pytest.mark.parametrize("name", ["fixture-run", "clean-run", "empty-run"])
def test_no_crashes(name):
    findings, errors = audit(name)
    assert errors == [], [e["error"] for e in errors]


@pytest.mark.parametrize("problem,check_id", EXPECTED.items())
def test_expected_ids(problem, check_id):
    findings, errors = audit("fixture-run")
    assert check_id in {f["id"] for f in findings}, f"{problem} was not reported as {check_id}"


def test_ids_match_checks():
    """--only and --skip use check ids, so every finding must carry one."""
    check_ids = {check_id for check_id, category, func in CHECKS}
    findings, errors = audit("fixture-run")
    strays = {f["id"] for f in findings} - check_ids
    assert not strays, f"findings with ids that aren't in CHECKS: {strays}"


def test_no_false_positives():
    findings, errors = audit("clean-run")
    loud = [f"{f['id']} ({f['key']})" for f in findings if is_at_least(f["severity"], "medium")]
    assert loud == []


def test_one_finding_per_mixed_resource():
    """The request and the console warning for the same http script merge into one finding."""
    findings, errors = audit("fixture-run")
    mixed = [f for f in findings if f["id"] == "https.mixed_content" and "cdn.other.com/a.js" in f["key"]]
    assert len(mixed) == 1


def test_one_finding_per_token():
    """The same JWT in a cookie, localStorage and a header is one alg_none finding."""
    findings, errors = audit("fixture-run")
    assert len([f for f in findings if f["id"] == "jwt.alg_none"]) == 1


def test_inside_banner_is_not_a_session_cookie():
    from netaudit.checks.cookies import is_session
    assert not is_session({"name": "inside_banner"})
    assert is_session({"name": "PHPSESSID"})
    assert is_session({"name": "laravel_session"})
    assert is_session({"name": "connect.sid"})


# ---- playbook: the learner-facing layer over every finding ----

def test_every_check_has_a_playbook_entry():
    """Each check id must map to a specific playbook entry (not just a category fallback)."""
    from netaudit.playbook import PLAYBOOK
    missing = [cid for cid, _, _ in CHECKS if cid not in PLAYBOOK]
    assert not missing, f"check ids with no playbook entry: {missing}"


def test_playbook_entries_are_well_formed():
    """Every entry needs plain words, a verify step, and at least one real doc link."""
    from netaudit.playbook import PLAYBOOK
    for cid, _, _ in CHECKS:
        entry = PLAYBOOK[cid]
        assert entry["plain"] and entry["impact"] and entry["why"], f"{cid} has empty text"
        assert entry["verify"], f"{cid} has no verify steps"
        assert entry["docs"], f"{cid} has no docs"
        for title, url in entry["docs"]:
            assert title and url.startswith("https://"), f"{cid} has a bad doc link: {url!r}"


def test_enrich_adds_fields_and_fills_url():
    from netaudit.playbook import enrich
    f = {"id": "cookies.no_httponly", "key": "", "cwe": "CWE-1004",
         "urls": ["https://site.example/login"], "count": 3, "evidence": "x"}
    out = enrich(f)
    assert out["plain"] and out["impact"] and out["verify"]
    assert any("https://site.example/login" in step for step in out["verify"])
    # the CWE becomes a doc link automatically
    assert any(d["url"].endswith("1004.html") for d in out["docs"])


def test_report_renders_attacker_sections():
    """The rendered report must speak to a learner, not only a developer."""
    from netaudit.cli import run_checks
    from netaudit.report import build_result, write_markdown
    run = load_run(HERE / "fixture-run")
    findings, errors, checks_run = run_checks(run, None, None)
    result = build_result(run, merge_findings(findings), errors, checks_run)
    out = HERE / "fixture-run" / "report.md"
    write_markdown(out, result)
    text = out.read_text()
    for marker in ["In plain words", "Check it yourself", "Learn more", "How to read the risk levels"]:
        assert marker in text, f"report is missing section: {marker}"
