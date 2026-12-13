from .config import MAX_EXAMPLE_URLS

# Most severe first
SEVERITIES = ["critical", "high", "medium", "low", "info"]

# confirmed: the data shows it directly (e.g. a cookie has no Secure flag)
# likely:    strong signal, small chance of a false positive
# candidate: the data only hints at it, needs an active test or a human to prove
CONFIDENCES = ["confirmed", "likely", "candidate"]


def make_finding(check_id, title, severity, category, url=None, key="", confidence="confirmed",
                 description="", evidence="", fix="", cwe=None):
    """One issue found by a check.

    `key` tells apart different issues from the same check (e.g. which header
    is missing). Findings with the same check_id and key are merged later.
    """
    return {
        "id": check_id,
        "key": key,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "category": category,
        "description": description,
        "evidence": evidence,
        "fix": fix,
        "cwe": cwe,
        "urls": [url] if url else [],
        "count": 1,
    }


def merge_findings(findings):
    """The same issue on 200 pages becomes one finding with count 200."""
    merged = {}
    for f in findings:
        key = f"{f['id']} {f['key']}"
        if key not in merged:
            merged[key] = dict(f)
            merged[key]["urls"] = list(f["urls"])
            continue

        entry = merged[key]
        entry["count"] += 1
        for url in f["urls"]:
            if url not in entry["urls"] and len(entry["urls"]) < MAX_EXAMPLE_URLS:
                entry["urls"].append(url)
    return list(merged.values())


def sort_key(f):
    return (SEVERITIES.index(f["severity"]), CONFIDENCES.index(f["confidence"]), f["id"], f["key"])


def is_at_least(severity, minimum):
    """True if `severity` is as bad as `minimum` or worse."""
    return SEVERITIES.index(severity) <= SEVERITIES.index(minimum)


def mask(value, keep=6):
    """Hide most of a secret so reports don't leak it: "eyJhbGciOi..." -> "eyJhbG…"."""
    value = str(value)
    if len(value) <= keep:
        return value
    return value[:keep] + "…"
