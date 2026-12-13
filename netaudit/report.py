import json
from datetime import datetime

from rich.table import Table

from .config import NETAUDIT_VERSION, FORMAT_VERSION
from .console import console
from .finding import SEVERITIES

COLORS = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}


def build_result(run, findings, errors, checks_run):
    """Everything that goes into findings.json."""
    counts = {}
    for severity in SEVERITIES:
        counts[severity] = len([f for f in findings if f["severity"] == severity])

    return {
        "format_version": FORMAT_VERSION,
        "netaudit_version": NETAUDIT_VERSION,
        "audited_at": datetime.now().isoformat(timespec="seconds"),
        "run": {
            "dir": str(run["dir"]),
            "kind": run["kind"],
            "url": run["url"],
            "netcap_format_version": run["meta"].get("format_version"),
            "pages": len(run["pages"]),
        },
        "checks_run": checks_run,
        "counts": counts,
        "errors": errors,
        "findings": findings,
    }


def write_json(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    tmp.replace(path)  # never leaves a half-written file if we're stopped mid-write


def write_markdown(path, result):
    run = result["run"]
    lines = [
        f"# netaudit report: {run['url']}",
        "",
        f"- Run folder: `{run['dir']}` ({run['kind']}, {run['pages']} pages)",
        f"- Audited at {result['audited_at']} by netaudit {result['netaudit_version']}",
        "- Passive analysis only. Findings marked *candidate* need an active test or a manual check to confirm.",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for severity, count in result["counts"].items():
        lines.append(f"| {severity} | {count} |")

    for f in result["findings"]:
        lines.append("")
        lines.append(f"## [{f['severity'].upper()}] {f['title']}")
        lines.append("")
        info = f"`{f['id']}` · confidence: {f['confidence']} · seen {f['count']}x"
        if f["cwe"]:
            info += f" · {f['cwe']}"
        lines.append(info)
        lines.append("")
        if f["description"]:
            lines += [f["description"], ""]
        if f["evidence"]:
            lines += ["**Evidence:**", "", "```", str(f["evidence"]), "```", ""]
        if f["fix"]:
            lines += [f"**Fix:** {f['fix']}", ""]
        if f["urls"]:
            lines += ["**Examples:**", ""]
            for url in f["urls"]:
                lines.append(f"- {url}")

    if result["errors"]:
        lines += ["", "## Internal errors", ""]
        for e in result["errors"]:
            lines.append(f"- `{e['check']}`: {e['error']}")

    path.write_text("\n".join(lines) + "\n")


def print_summary(result):
    table = Table(title=f"netaudit: {result['run']['url']}")
    table.add_column("Severity")
    table.add_column("Confidence")
    table.add_column("Finding")
    table.add_column("Seen", justify="right")
    for f in result["findings"]:
        color = COLORS[f["severity"]]
        table.add_row(f"[{color}]{f['severity']}[/{color}]", f["confidence"], f["title"], str(f["count"]))
    console.print(table)

    parts = []
    for severity, count in result["counts"].items():
        if count:
            parts.append(f"{count} {severity}")
    console.print(f"{len(result['findings'])} findings ({', '.join(parts) or 'none'}) from {len(result['checks_run'])} checks")
    if result["errors"]:
        console.print(f"[red]{len(result['errors'])} checks crashed[/red], see report.md")
