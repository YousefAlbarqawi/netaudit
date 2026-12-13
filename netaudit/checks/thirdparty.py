import re
from collections import Counter
from urllib.parse import urljoin, urlparse

from ..finding import make_finding
from ..loader import all_records, read_body
from ..sites import same_site, host_of
from .html import parse_page
from .patterns import find_pii

# Hosts where anyone can publish files, so a script from them can be anything
RISKY_HOSTS = ("raw.githubusercontent.com", "gist.githubusercontent.com", "pastebin.com", "rawgit.com",
               "cdn.rawgit.com", "s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
               "firebasestorage.googleapis.com", "dropboxusercontent.com", "glitch.me", "herokuapp.com", "000webhostapp.com")

# Response bodies of services whose resource was deleted, so anyone can claim the name
TAKEOVER_SIGNS = {
    "AWS S3": "NoSuchBucket",
    "GitHub Pages": "There isn't a GitHub Pages site here",
    "Heroku": "no-such-app",
    "Azure": "404 Web Site not found",
    "Shopify": "Sorry, this shop is currently unavailable",
    "Fastly": "Fastly error: unknown domain",
    "Netlify": "Not Found - Request ID",
    "Pantheon": "The gods are wise, but do not know of the site which you seek",
    "Ghost": "The thing you were looking for is no longer here",
    "Surge": "project not found",
    "Bitbucket": "Repository not found",
    "Tumblr": "There's nothing here.",
    "Zendesk": "Help Center Closed",
}

TRACKERS = ("google-analytics.com", "googletagmanager.com", "doubleclick.net", "facebook.net", "facebook.com/tr",
            "hotjar.com", "segment.com", "segment.io", "mixpanel.com", "amplitude.com", "fullstory.com",
            "clarity.ms", "linkedin.com/px", "ads-twitter.com", "tiktok.com", "criteo", "taboola", "outbrain",
            "quantserve", "scorecardresearch", "newrelic", "nr-data.net", "sentry.io", "intercom", "heapanalytics", "logrocket")


def third_party_assets(run):
    """(page, tag dict, url, kind) for scripts and stylesheets from other sites."""
    for page in run["pages"]:
        parsed = parse_page(page)
        for s in parsed.scripts:
            if s.get("src"):
                yield page, s, urljoin(page["final_url"], s["src"]), "script"
        for link in parsed.links:
            if "stylesheet" in link.get("rel", "").lower() and link.get("href"):
                yield page, link, urljoin(page["final_url"], link["href"]), "stylesheet"


def no_sri(run):
    findings = []
    for page, tag, url, kind in third_party_assets(run):
        if not url.startswith("http") or same_site(url, run["url"]):
            continue
        if not tag.get("integrity"):
            findings.append(make_finding(
                "thirdparty.no_sri", f"Third-party {kind} without integrity check", "medium" if kind == "script" else "low", "thirdparty",
                url=page["final_url"], key=url, cwe="CWE-353", evidence=url,
                description=f"If {host_of(url)} is hacked or changes the file, the new code runs on this site with full access.",
                fix="Add integrity=\"sha384-…\" and crossorigin=\"anonymous\", or host the file yourself."))
        elif not tag.get("crossorigin"):
            findings.append(make_finding(
                "thirdparty.sri_no_crossorigin", "integrity without crossorigin", "info", "thirdparty",
                url=page["final_url"], key=url, evidence=url,
                description="Without crossorigin the browser can't check the hash and blocks the file.",
                fix="Add crossorigin=\"anonymous\"."))
    return findings


def dangerous_cdn(run):
    findings = []
    for page, tag, url, kind in third_party_assets(run):
        host = host_of(url)
        unpinned = ("unpkg.com" in host or "jsdelivr.net" in host) and ("@latest" in url or not re.search(r"@\d", url))
        if any(host == h or host.endswith("." + h) for h in RISKY_HOSTS) or unpinned:
            findings.append(make_finding(
                "thirdparty.dangerous_cdn", f"{kind.title()} from a host anyone can publish to", "medium", "thirdparty",
                url=page["final_url"], key=url, confidence="likely", cwe="CWE-829", evidence=url,
                description="Whoever controls that bucket, repo or package version controls code on this site." + (" The version isn't pinned, so it changes on every release." if unpinned else ""),
                fix="Host the file yourself, or pin an exact version with an integrity hash."))
    return findings


def dead_domain(run):
    findings = []
    for page, rec in all_records(run):
        failure = rec.get("failure") or ""
        if "ERR_NAME_NOT_RESOLVED" in failure and not same_site(rec["url"], run["url"]):
            severity = "high" if rec["resource_type"] in ("script", "stylesheet", "document") else "low"
            findings.append(make_finding(
                "thirdparty.dead_domain", f"{rec['resource_type'].title()} loaded from a domain that doesn't exist", severity, "thirdparty",
                url=page["final_url"], key=rec["host"], confidence="candidate", cwe="CWE-829", evidence=f"{rec['url']}: {failure}",
                description="If this domain is free to register, anyone who buys it can serve code to this site.",
                fix="Remove the reference, or register the domain yourself."))
    return findings


def bucket_takeover(run):
    findings = []
    for page, rec in all_records(run):
        if not rec["status"] or rec["status"] < 400:
            continue
        body = read_body(page, rec) or ""
        for service, sign in TAKEOVER_SIGNS.items():
            if sign in body:
                findings.append(make_finding(
                    "thirdparty.bucket_takeover", f"Points to a deleted {service} resource", "high", "thirdparty",
                    url=rec["url"], key=rec["host"], confidence="likely", cwe="CWE-284", evidence=f"{rec['status']}: '{sign}'",
                    description=f"The {service} resource behind this address is gone. Someone else can often create one with the same name and serve their own content here.",
                    fix="Remove the DNS record / reference, or claim the resource again."))
    return findings


def trackers(run):
    hosts = Counter()
    for page, rec in all_records(run):
        if any(t in rec["url"] for t in TRACKERS):
            hosts[rec["host"]] += 1
    if not hosts:
        return []
    return [make_finding(
        "thirdparty.trackers", f"{len(hosts)} analytics/tracking services", "info", "thirdparty", url=run["url"],
        evidence="\n".join(f"{h} ({n} requests)" for h, n in hosts.most_common()),
        description="These services see what visitors do, and session recorders can capture what they type.",
        fix="Check each is needed and covered by the privacy policy.")]


def data_to_third_party(run):
    findings = []
    for page, rec in all_records(run):
        if same_site(rec["url"], run["url"]):
            continue
        sent = (rec.get("post_data") or "") + " " + urlparse(rec["url"]).query
        found = {kind for kind, value in find_pii(sent)}
        if found:
            findings.append(make_finding(
                "thirdparty.data_to_third_party", "Personal data sent to a third party", "medium", "thirdparty",
                url=rec["url"].split("?")[0], key=f"{rec['host']} {','.join(sorted(found))}", confidence="likely", cwe="CWE-359",
                evidence=f"{rec['method']} to {rec['host']} contains: {', '.join(sorted(found))}",
                description="User data (emails, card numbers) goes to an outside service.",
                fix="Strip personal data before sending to analytics or ad services."))
    return findings


def iframes(run):
    findings = []
    for page in run["pages"]:
        for frame in parse_page(page).iframes:
            src = urljoin(page["final_url"], frame.get("src", ""))
            if src.startswith("http") and not same_site(src, run["url"]) and "sandbox" not in frame:
                findings.append(make_finding(
                    "thirdparty.iframes", "Third-party iframe without sandbox", "low", "thirdparty", url=page["final_url"],
                    key=host_of(src), cwe="CWE-1021", evidence=src,
                    description="The frame can run scripts, open popups and navigate the top page.",
                    fix="Add sandbox with only the permissions it needs."))
    return findings


def inventory(run):
    hosts = Counter()
    for page, rec in all_records(run):
        if rec.get("host") and not same_site(rec["url"], run["url"]):
            hosts[rec["host"]] += 1
    if not hosts:
        return []
    return [make_finding(
        "thirdparty.inventory", f"{len(hosts)} third-party hosts", "info", "thirdparty", url=run["url"],
        evidence="\n".join(f"{h} ({n})" for h, n in hosts.most_common(50)),
        description="Every host the site loads from can affect its security.",
        fix="Review the list.")]
