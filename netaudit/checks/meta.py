from ..finding import make_finding

# Checks that need response bodies, so we can tell people what was skipped
BODY_CHECKS = "secrets in responses, leaks, libraries (banners), dom, injection.reflected_params"


def no_bodies(run):
    if run["meta"].get("options", {}).get("bodies"):
        return []
    return [make_finding(
        "meta.no_bodies", "netcap ran without --bodies", "info", "meta", url=run["url"],
        evidence=f"options.bodies is false",
        description=f"Response bodies weren't saved, so these checks saw much less: {BODY_CHECKS}.",
        fix="Capture again with --bodies for a full audit.")]


def nav_failed(run):
    failed = [p["url"] for p in run["pages"] if p["meta"].get("nav_error")]
    if not failed:
        return []
    return [make_finding(
        "meta.nav_failed", f"{len(failed)} pages failed to load", "info", "meta", url=run["url"],
        evidence="\n".join(failed[:20]),
        description="These pages have little or no data, so they're barely audited.",
        fix="Check why they failed and capture them again.")]


def logged_in(run):
    if not run["meta"].get("options", {}).get("session"):
        return []
    return [make_finding(
        "meta.session", "Captured while logged in", "info", "meta", url=run["url"],
        description="Findings reflect the logged-in view. The run folder holds live session cookies: keep it private.",
        fix="No fix needed.")]


def failed_requests(run):
    total = sum(len(p["records"]) for p in run["pages"])
    failed = sum(1 for p in run["pages"] for r in p["records"] if r.get("failure") and "ERR_ABORTED" not in r["failure"])
    if not total or failed / total < 0.1:
        return []
    return [make_finding(
        "meta.failed_requests", f"{failed} of {total} requests failed", "info", "meta", url=run["url"],
        description="A lot of the traffic is missing, so the audit is incomplete.",
        fix="Check the network and capture again.")]
