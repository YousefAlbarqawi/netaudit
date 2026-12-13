import json
from datetime import datetime

from rich.table import Table

from .config import NETAUDIT_VERSION, FORMAT_VERSION
from .console import console
from .finding import SEVERITIES
from .playbook import enrich, SAFE_NOTE

COLORS = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
ICONS = {"critical": "🔴", "high": "🔴", "medium": "🟡", "low": "🔵", "info": "⚪"}
# How bad is this, in plain words?
SEVERITY_PLAIN = {
    "critical": "An attacker could take over or extract data right now.",
    "high": "An attacker could likely do real damage.",
    "medium": "On its own it's limited, but it helps an attacker or weakens a defense.",
    "low": "Minor. Worth tidying up, low risk by itself.",
    "info": "Not a problem, just something worth knowing.",
}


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
        "findings": [enrich(f) for f in findings],
    }


def write_json(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    tmp.replace(path)  # never leaves a half-written file if we're stopped mid-write


def finding_lines(f, related):
    """One finding written out for a learner: what it is, how it's abused, how to check, where to read."""
    icon = ICONS.get(f["severity"], "")
    seen = f"seen on {f['count']} page{'s' if f['count'] != 1 else ''}"
    lines = ["", f"### {icon} {f['severity'].upper()} · {f['title']}", ""]
    lines += [f"`{f['id']}` · {f['category']} · {f['confidence']} · {seen}", ""]

    # Plain-words summary as a blockquote so it stands out.
    if f.get("plain"):
        lines += [f"> **In plain words:** {f['plain']}", ""]

    if f.get("impact"):
        lines += [f"**What it could lead to:** {f['impact']}", ""]

    if f.get("why"):
        lines += [f"**Why it matters:** {f['why']}", ""]

    if f.get("verify"):
        lines += [f"**Check it yourself** *(only on sites you're allowed to test)*", ""]
        for i, step in enumerate(f["verify"], 1):
            lines.append(f"{i}. {step}")
        lines.append("")

    if f["evidence"]:
        lines += ["**What we saw:**", "", "```", str(f["evidence"]), "```", ""]

    if f["urls"]:
        shown = f["urls"]
        extra = f["count"] - len(shown)
        tail = f" (+{extra} more)" if extra > 0 else ""
        lines += ["**Where:** " + " · ".join(shown) + tail, ""]

    if related:
        lines += ["**Related findings:** " + "; ".join(related), ""]

    if f.get("docs"):
        links = " · ".join(f"[{d['title']}]({d['url']})" for d in f["docs"])
        lines += [f"**Learn more:** {links}", ""]

    if f["fix"]:
        lines += ["<details><summary>How the site owner would fix it</summary>", "",
                  f["fix"], "", "</details>", ""]
    return lines


def related_titles(f, findings):
    """Other non-info findings that share an example URL with this one."""
    urls = set(f["urls"])
    return [o["title"] for o in findings
            if o is not f and o["severity"] != "info" and urls & set(o["urls"])][:5]


def verdict(counts):
    """One plain-English sentence summing up how exposed the site looks."""
    serious = counts["critical"] + counts["high"]
    weaker = counts["medium"] + counts["low"]
    if serious:
        head = f"🚨 This site has {serious} serious problem{'s' if serious != 1 else ''} an attacker could likely use."
    elif weaker:
        head = f"⚠️ No critical problems, but {weaker} weaker spot{'s' if weaker != 1 else ''} that make attacks easier."
    else:
        head = "✅ No real problems found in this capture. See the notes below for things worth knowing."
    if serious and weaker:
        head += f" Plus {weaker} weaker spot{'s' if weaker != 1 else ''} that help other attacks."
    return head


def write_markdown(path, result):
    run = result["run"]
    counts = result["counts"]
    lines = [
        f"# Security findings for {run['url']}",
        "",
        verdict(counts),
        "",
        "**How to read the risk levels:**",
        "",
        "| | Level | What it means |",
        "|---|---|---|",
    ]
    for severity in SEVERITIES:
        lines.append(f"| {ICONS[severity]} | **{severity}** ({counts[severity]}) | {SEVERITY_PLAIN[severity]} |")
    lines += [
        "",
        f"> {SAFE_NOTE}",
        "",
        f"<sub>Run folder: `{run['dir']}` ({run['kind']}, {run['pages']} pages) · "
        f"audited {result['audited_at']} by netaudit {result['netaudit_version']} · "
        f"passive analysis — *candidate* findings need a manual check to confirm.</sub>",
    ]

    # Real problems, grouped by category. Groups with the worst finding come first.
    problems = [f for f in result["findings"] if f["severity"] != "info"]
    categories = []
    for f in problems:  # findings are already sorted most severe first
        if f["category"] not in categories:
            categories.append(f["category"])
    if problems:
        lines += ["", "---", "", "## Problems found"]
    for category in categories:
        lines += ["", f"## {category}"]
        for f in problems:
            if f["category"] == category:
                lines += finding_lines(f, related_titles(f, problems))

    # Info findings are notes and inventories: one short table is enough
    notes = [f for f in result["findings"] if f["severity"] == "info"]
    if notes:
        lines += ["", "---", "", "## Notes (info)",
                  "", "Not problems, just things worth knowing about the site or the capture.",
                  "", "| Check | Finding | Seen | Example |", "|---|---|---|---|"]
        for f in notes:
            example = f["urls"][0] if f["urls"] else ""
            title = f["title"].replace("|", "/")
            lines.append(f"| `{f['id']}` | {title} | {f['count']} | {example} |")
        lines += ["", "Run with `--only <check id>` and read findings.json for the evidence behind a note."]

    if result["errors"]:
        lines += ["", "## Internal errors", ""]
        for e in result["errors"]:
            lines.append(f"- `{e['check']}`: {e['error']}")

    path.write_text("\n".join(lines) + "\n")


def print_summary(result):
    """Table of real problems. Info findings are only counted, they're in report.md."""
    console.print(f"[bold]{verdict(result['counts'])}[/bold]")
    table = Table(title=f"netaudit: {result['run']['url']}")
    table.add_column("Risk")
    table.add_column("Problem")
    table.add_column("Attacker could…")
    table.add_column("Seen", justify="right")
    notes = 0
    for f in result["findings"]:
        if f["severity"] == "info":
            notes += 1
            continue
        color = COLORS[f["severity"]]
        risk = f"{ICONS.get(f['severity'], '')} [{color}]{f['severity']}[/{color}]"
        table.add_row(risk, f["title"], f.get("impact", ""), str(f["count"]))
    console.print(table)
    if notes:
        console.print(f"[dim]+ {notes} info notes in report.md[/dim]")

    parts = []
    for severity, count in result["counts"].items():
        if count:
            parts.append(f"{count} {severity}")
    problem_count = len([f for f in result["findings"] if f["severity"] != "info"])
    console.print(f"{problem_count} problems ({', '.join(parts) or 'none'}) from {len(result['checks_run'])} checks")
    console.print("[dim]Open report.md for how each works, how to check it, and links to read more.[/dim]")
    if result["errors"]:
        console.print(f"[red]{len(result['errors'])} checks crashed[/red], see report.md")
