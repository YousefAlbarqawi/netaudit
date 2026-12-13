# netaudit output format

**format_version: 1**

Each audit writes `<out>/<run folder name>/findings.json`, `surface.json` and `report.md`. `report.md` is for humans and can change at any time. Tools should read the two JSON files.

New fields can be added without changing `format_version`. It changes only if a field is renamed, removed, or changes meaning.

## findings.json

| Field | Type | Meaning |
|---|---|---|
| `format_version` | int | Version of this format |
| `netaudit_version` | string | Tool version |
| `audited_at` | string | Local time, ISO 8601 |
| `run` | object | `dir`, `kind` (`capture`/`crawl`), `url`, `netcap_format_version`, `pages` |
| `checks_run` | list of strings | Ids of the checks that ran |
| `counts` | object | Findings per severity |
| `errors` | list | Checks that crashed: `check`, `error`, `trace` |
| `findings` | list | Below, sorted most severe first |

### A finding

| Field | Type | Meaning |
|---|---|---|
| `id` | string | The check that found it, e.g. `headers.missing`. Always one of `checks_run`, so you can pass it to `--only` |
| `key` | string | Tells apart issues from the same check, e.g. the header name |
| `title` | string | Short description |
| `severity` | string | `critical`, `high`, `medium`, `low`, `info` |
| `confidence` | string | `confirmed`, `likely`, `candidate` |
| `category` | string | Group, e.g. `headers` |
| `description` | string | Why it matters (developer-oriented) |
| `evidence` | string | What in the data shows it |
| `fix` | string | How a site owner would fix it |
| `cwe` | string or null | e.g. `CWE-693` |
| `urls` | list of strings | Up to 5 example URLs |
| `count` | int | How many times it was seen across pages |
| `plain` | string | One plain-language sentence a non-expert can understand |
| `impact` | string | Short phrase: what an attacker could end up with |
| `why` | string | Why attackers care about this class of weakness |
| `verify` | list of strings | Harmless, read-only steps to confirm it yourself (authorized testing only). `{url}` is pre-filled with the first example URL |
| `docs` | list of objects | Reputable reading, each `{title, url}`. A CWE link is appended automatically when `cwe` is set |

The `plain`, `impact`, `why`, `verify` and `docs` fields come from `netaudit/playbook.py`, which is joined onto each finding at report time. They are additive, so `format_version` stays `1`.

## surface.json

Every endpoint on the site netaudit could find, for a future active tester. It comes from the recorded requests, the forms in `page.html`, netcap's `api_routes.json` and `routes.json`, and API paths written in the site's JavaScript.

| Field | Type | Meaning |
|---|---|---|
| `url` | string | Start URL of the run |
| `endpoints` | list | Below, sorted by URL |
| `websockets` | list of strings | WebSocket URLs, without query strings |

### An endpoint

| Field | Type | Meaning |
|---|---|---|
| `method` | string | `GET`, `POST`, ... |
| `url` | string | Address with ids replaced by `{id}`, like `api_routes.json` |
| `params` | object | Parameter names by where they go: `query`, `form`, `json` and `headers`. `headers` only lists `x-*` and `authorization` |
| `content_types` | list of strings | Response content types seen |
| `statuses` | list of int or null | Every status seen. `null` means no response arrived |
| `auth` | list of strings | How requests were authenticated: `cookie`, `bearer`, `authorization`, `none` |
| `sources` | list of strings | Where it was found: `recorded`, `form`, `api_routes`, `route (not visited)`, `javascript` |
| `examples` | list of strings | Up to 3 real URLs |
