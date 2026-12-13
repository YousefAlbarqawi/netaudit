# netaudit output format

**format_version: 1**

Each audit writes `<out>/<run folder name>/findings.json` and `report.md`. `report.md` is for humans and can change at any time. Tools should read `findings.json`.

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
| `id` | string | Check id, e.g. `headers.missing` |
| `key` | string | Tells apart issues from the same check, e.g. the header name |
| `title` | string | Short description |
| `severity` | string | `critical`, `high`, `medium`, `low`, `info` |
| `confidence` | string | `confirmed`, `likely`, `candidate` |
| `category` | string | Group, e.g. `headers` |
| `description` | string | Why it matters |
| `evidence` | string | What in the data shows it |
| `fix` | string | How to fix it |
| `cwe` | string or null | e.g. `CWE-693` |
| `urls` | list of strings | Up to 5 example URLs |
| `count` | int | How many times it was seen across pages |
