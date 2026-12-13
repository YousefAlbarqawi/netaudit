import time
import traceback
from pathlib import Path

import typer

from .checks import CHECKS
from .checks.surface import surface
from .console import console
from .finding import SEVERITIES, merge_findings, sort_key, is_at_least
from .loader import load_run
from .report import build_result, write_json, write_markdown, print_summary

app = typer.Typer()


def split_list(text):
    """"headers,cookies" -> ["headers", "cookies"]. None stays None."""
    if not text:
        return None
    return [part.strip() for part in text.split(",") if part.strip()]


def wanted(check_id, category, only, skip):
    """--only and --skip can name a category (headers) or one check (headers.missing)."""
    if only and check_id not in only and category not in only:
        return False
    if skip and (check_id in skip or category in skip):
        return False
    return True


def run_checks(run, only, skip):
    findings = []
    errors = []
    checks_run = []

    for check_id, category, func in CHECKS:
        if not wanted(check_id, category, only, skip):
            continue
        checks_run.append(check_id)
        # One broken check shouldn't stop the others, so log it and move on
        try:
            findings += func(run)
        except Exception as e:
            console.print(f"[red]Check {check_id} crashed:[/red] {type(e).__name__}: {e}")
            errors.append({
                "check": check_id,
                "error": f"{type(e).__name__}: {e}",
                "trace": traceback.format_exc()
            })

    return findings, errors, checks_run


@app.command()
def audit(run_dir: str, out: str = "audits", min_severity: str = "info", only: str | None = None, skip: str | None = None):
    t0 = time.time()
    if min_severity not in SEVERITIES:
        console.print(f"[red]--min-severity must be one of:[/red] {', '.join(SEVERITIES)}")
        raise typer.Exit(code=1)

    run = load_run(run_dir)
    if run is None:
        console.print(f"[red]No meta.json in[/red] {run_dir} [yellow]hint: give a netcap run folder like out/site.com-20261213-211518[/yellow]")
        raise typer.Exit(code=1)
    console.print(f"Loaded [cyan]{run['url']}[/cyan]: {run['kind']}, {len(run['pages'])} pages")

    only_list = split_list(only)
    skip_list = split_list(skip)
    findings, errors, checks_run = run_checks(run, only_list, skip_list)

    findings = merge_findings(findings)
    findings = [f for f in findings if is_at_least(f["severity"], min_severity)]
    findings.sort(key=sort_key)

    result = build_result(run, findings, errors, checks_run)
    out_dir = Path(out) / run["name"]
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(out_dir / "findings.json", result)
    write_markdown(out_dir / "report.md", result)
    # The full endpoint list for a future active tester (see FORMAT.md)
    try:
        write_json(out_dir / "surface.json", surface(run))
    except Exception as e:
        console.print(f"[red]Couldn't build surface.json:[/red] {type(e).__name__}: {e}")

    print_summary(result)
    console.print(f"Done in {time.time() - t0:.1f}s -> [cyan]{out_dir}[/cyan]")
