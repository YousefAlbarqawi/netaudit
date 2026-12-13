from urllib.parse import urlparse, parse_qsl

from ..finding import make_finding, mask
from ..loader import all_records
from ..sites import same_site, host_of

REDIRECT_PARAMS = ("next", "url", "redirect", "redirect_uri", "redirect_url", "return", "returnto", "return_to",
                   "returnurl", "continue", "dest", "destination", "goto", "go", "target", "to", "out", "callback", "r", "u")
TOKEN_WORDS = ("token", "code", "session", "sid", "key", "auth", "password", "access_token", "id_token")


def looks_like_url(value):
    return value.startswith(("http://", "https://", "//", "/\\")) or value.startswith("%2F%2F")


def redirect_params(url):
    for name, value in parse_qsl(urlparse(url).query, keep_blank_values=True):
        if name.lower() in REDIRECT_PARAMS and looks_like_url(value):
            yield name, value


def open_redirect_param(run):
    findings = []
    for page, rec in all_records(run):
        for name, value in redirect_params(rec["url"]):
            findings.append(make_finding(
                "redirects.open_redirect_param", "URL parameter holds a redirect target", "medium", "redirects",
                url=rec["url"], key=f"{host_of(rec['url'])}{urlparse(rec['url']).path} {name}", confidence="candidate",
                cwe="CWE-601", evidence=f"{name}={value}",
                description="If the server redirects to this value without checking it, attackers can make links on this site send users anywhere (phishing, token theft).",
                fix="Only allow relative paths or a fixed list of hosts."))
    return findings


def open_redirect_observed(run):
    """A redirect hop's target matches a URL parameter of the hop before it."""
    findings = []
    for page, rec in all_records(run):
        chain = rec.get("redirect_chain") or []
        for a, b in zip(chain, chain[1:]):
            for name, value in redirect_params(a):
                if value.startswith("//"):
                    value = "https:" + value
                if host_of(value) == host_of(b) and not same_site(b, run["url"]):
                    findings.append(make_finding(
                        "redirects.open_redirect_observed", "Open redirect to another site", "high", "redirects",
                        url=a, key=name, confidence="likely", cwe="CWE-601", evidence=f"{a}\n-> {b}",
                        description="The site redirected to the host given in the URL parameter. Try another host to confirm.",
                        fix="Only allow relative paths or a fixed list of hosts."))
    return findings


def long_chain(run):
    findings = []
    for page, rec in all_records(run):
        chain = rec.get("redirect_chain") or []
        if len(chain) > 4 and not rec.get("redirected"):
            findings.append(make_finding(
                "redirects.long_chain", "Long redirect chain", "info", "redirects", url=chain[0],
                evidence="\n-> ".join(chain),
                description="Every hop is another place for tokens to leak and for a downgrade to happen.",
                fix="Redirect straight to the final URL."))
    return findings


def token_in_redirect(run):
    """Tokens in redirect URLs end up in logs and Referer headers of every hop."""
    findings = []
    for page, rec in all_records(run):
        chain = rec.get("redirect_chain") or []
        if not chain or rec.get("redirected"):
            continue
        for url in chain[1:]:
            for name, value in parse_qsl(urlparse(url).query + "&" + urlparse(url).fragment):
                if name.lower() in TOKEN_WORDS and len(value) > 8:
                    third_party = not same_site(url, run["url"])
                    findings.append(make_finding(
                        "redirects.token_in_redirect",
                        "Token passed through a redirect" + (" to another site" if third_party else ""),
                        "medium", "redirects", url=url.split("?")[0], key=f"{'other site' if third_party else 'same site'} {name}", cwe="CWE-598",
                        evidence=f"{name}={mask(value)} in {url.split('?')[0]}",
                        description="Tokens in redirect URLs are saved in logs and browser history and can leak through Referer.",
                        fix="Use short-lived single-use codes (with PKCE for OAuth) and post tokens instead of putting them in URLs."))
    return findings
