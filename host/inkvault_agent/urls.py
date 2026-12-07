"""URL helpers: the domain that goes into the fill plan."""
import urllib.parse


def domain_of(url):
    """Host name as the browser shows it: lower case, no port, no trailing dot.
    IDN hosts stay in their xn-- (punycode) form, which is what the browser's DocURL gives.
    None for non-web URLs (about:, file:, data:, chrome:...)."""
    if not url:
        return None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    host = (parts.hostname or "").rstrip(".").lower()
    return host or None
