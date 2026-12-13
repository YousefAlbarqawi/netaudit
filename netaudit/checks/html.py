from html.parser import HTMLParser


class PageParser(HTMLParser):
    """Collects the tags the checks care about. Every tag becomes a plain dict
    of its attributes (names in lower case, missing values become "")."""

    def __init__(self):
        super().__init__()
        self.forms = []      # {"action", "method", "inputs": [attrs, ...]}
        self.scripts = []    # attrs + "text" for inline scripts
        self.links = []      # <link>
        self.iframes = []
        self.metas = []
        self.anchors = []    # <a>
        self.bases = []
        self.comments = []
        self.handlers = 0    # how many onclick=, onload=, ... attributes
        self._in_script = None

    def handle_starttag(self, tag, attrs):
        attrs = {name.lower(): (value or "") for name, value in attrs}
        self.handlers += len([n for n in attrs if n.startswith("on")])

        if tag == "form":
            attrs["method"] = attrs.get("method", "get").lower()
            attrs["inputs"] = []
            self.forms.append(attrs)
        elif tag in ("input", "textarea", "select", "button") and self.forms:
            attrs["tag"] = tag
            self.forms[-1]["inputs"].append(attrs)
        elif tag == "script":
            attrs["text"] = ""
            self.scripts.append(attrs)
            self._in_script = attrs
        elif tag == "link":
            self.links.append(attrs)
        elif tag == "iframe":
            self.iframes.append(attrs)
        elif tag == "meta":
            self.metas.append(attrs)
        elif tag == "a":
            self.anchors.append(attrs)
        elif tag == "base":
            self.bases.append(attrs)

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = None

    def handle_data(self, data):
        if self._in_script is not None:
            self._in_script["text"] += data

    def handle_comment(self, data):
        self.comments.append(data)


def parse_html(text):
    parser = PageParser()
    try:
        parser.feed(text)
    except Exception:
        pass  # broken HTML: keep whatever was collected before the error
    return parser


def parse_page(page):
    """parse_html of a page's final HTML, cached on the page."""
    from ..loader import read_html
    if "_parsed" not in page:
        page["_parsed"] = parse_html(read_html(page))
    return page["_parsed"]
