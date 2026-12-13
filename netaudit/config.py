NETAUDIT_VERSION = "0.1.0"
FORMAT_VERSION = 1                    # version of findings.json, see FORMAT.md
SUPPORTED_NETCAP_FORMATS = {1}        # netcap format_version values we know how to read
MAX_BODY_BYTES = 5 * 1024 * 1024      # bigger bodies are skipped when reading as text
MAX_EXAMPLE_URLS = 5                  # example URLs kept per finding

# content-types we treat as text when reading bodies
TEXT_TYPES = ("text/", "javascript", "json", "xml", "html", "x-www-form-urlencoded", "graphql")
