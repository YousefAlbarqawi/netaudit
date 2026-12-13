from urllib.parse import urlparse


def host_of(url):
    """https://www.Site.com/x -> site.com"""
    host = str(urlparse(url).hostname).lower()
    return host.removeprefix("www.")


def same_site(url, start_url):
    """True if url is on the start host or one of its subdomains."""
    host = host_of(url)
    base = host_of(start_url)
    return host == base or host.endswith("." + base)
