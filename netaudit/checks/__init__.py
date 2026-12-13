from . import headers

# Every check: (id, category, function). A check takes the run dict and
# returns a list of findings. To add one, write the function in a module
# here and add a line to this list.
CHECKS = [
    ("headers.missing", "headers", headers.missing_headers),
]
