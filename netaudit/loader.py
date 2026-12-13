import json
from datetime import datetime
from pathlib import Path

from .config import SUPPORTED_NETCAP_FORMATS, MAX_BODY_BYTES, TEXT_TYPES
from .console import console


def read_json(path):
    """Read a JSON file. Returns None if it's missing or broken, instead of crashing."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        console.print(f"[yellow]Couldn't read[/yellow] {path}: {e}")
        return None


def read_dict(path):
    data = read_json(path)
    if not isinstance(data, dict):
        return {}
    return data


def read_list(path):
    # netcap writes {"error": ...} instead of a list when it couldn't read
    # something (e.g. cookies.json), so a list file can hold a dict.
    data = read_json(path)
    if not isinstance(data, list):
        return []
    return data


def load_page(page_dir):
    """Read one capture folder (a single capture, or pages/NNNN of a crawl) into a dict."""
    meta = read_dict(page_dir / "meta.json")
    page_json = read_dict(page_dir / "page.json")  # only crawl pages have this

    url = page_json.get("url") or meta.get("url")
    return {
        "dir": page_dir,
        "url": url,
        "final_url": page_json.get("final_url") or meta.get("final_url") or url,
        "status": page_json.get("status"),
        "meta": meta,
        "page_json": page_json,
        "records": read_list(page_dir / "records.json"),
        "websockets": read_list(page_dir / "websockets.json"),
        "console": read_list(page_dir / "console.json"),
        "cookies": read_list(page_dir / "cookies.json"),
        "storage": read_list(page_dir / "storage.json"),
        "frames": read_list(page_dir / "frames.json"),
    }


def load_run(run_dir):
    """Read a whole netcap run folder. Returns a dict, or None if it isn't a run folder."""
    run_dir = Path(run_dir)
    if not (run_dir / "meta.json").exists():
        return None
    meta = read_dict(run_dir / "meta.json")

    version = meta.get("format_version")
    if version not in SUPPORTED_NETCAP_FORMATS:
        # Warn instead of stopping: most fields probably still mean the same thing
        console.print(f"[yellow]Warning: netcap format_version {version} is new to us, results may be wrong[/yellow]")

    # A crawl is many capture folders in pages/; a capture is one folder.
    # Either way the checks get a list of pages, so they don't care which.
    if meta.get("kind") == "crawl":
        page_dirs = sorted(p for p in (run_dir / "pages").iterdir() if p.is_dir())
        kind = "crawl"
    else:
        page_dirs = [run_dir]
        kind = "capture"

    # Keys starting with _ (like run["_bodies"]) are added later by checks as
    # caches, so work shared by several checks only happens once.
    return {
        "dir": run_dir,
        "name": run_dir.name,
        "kind": kind,
        "url": meta.get("url", ""),
        "meta": meta,
        "pages": [load_page(p) for p in page_dirs],
        "routes": read_list(run_dir / "routes.json"),
        "api_routes": read_list(run_dir / "api_routes.json"),
    }


# ---- helpers for checks --------------------------------------------------

def main_document(page):
    """The record of the page itself (after redirects), not its scripts and images."""
    docs = [r for r in page["records"] if r["resource_type"] == "document" and not r.get("redirected")]
    for rec in docs:
        if rec["url"] == page["final_url"]:
            return rec
    if docs:
        return docs[0]
    return None


def read_body(page, rec):
    """A record's response body as text. None if it wasn't saved, is binary, or is huge."""
    if not rec.get("body_path"):
        return None

    headers = rec.get("response_headers") or {}
    content_type = headers.get("content-type", "").lower()
    if content_type and not any(t in content_type for t in TEXT_TYPES):
        return None  # images, fonts, ...

    path = page["dir"] / rec["body_path"]
    if not path.exists() or path.stat().st_size > MAX_BODY_BYTES:
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def read_html(page):
    """The final rendered DOM (page.html), or "" if netcap couldn't save it."""
    # Many checks read the same page, so keep it after the first read
    if "_html" not in page:
        path = page["dir"] / "page.html"
        page["_html"] = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    return page["_html"]


def all_records(run):
    """Every (page, record) in the run. A crawl loads the same script on every
    page, so each method + url is only given once."""
    seen = set()
    for page in run["pages"]:
        for rec in page["records"]:
            key = f"{rec['method']} {rec['url']}"
            if key in seen:
                continue
            seen.add(key)
            yield page, rec


def text_bodies(run):
    """Every readable response body as (page, record, text), plus each page's
    final HTML (record is None for that one). Read once, then reused."""
    if "_bodies" not in run:
        bodies = []
        for page, rec in all_records(run):
            text = read_body(page, rec)
            if text:
                bodies.append((page, rec, text))
        for page in run["pages"]:
            html = read_html(page)
            if html:
                bodies.append((page, None, html))
        run["_bodies"] = bodies
    return run["_bodies"]


def run_time(run):
    """When the capture happened, as a unix timestamp (from meta.json)."""
    try:
        return datetime.fromisoformat(run["meta"]["started_at"]).timestamp()
    except (KeyError, TypeError, ValueError):
        return datetime.now().timestamp()
