"""
MEMBER 1 : URL Structure & Protocol Checker   (structure_check.py)
Name : ______________________   USN : ______________
Job  : Split the link into parts and check HOW it is built
       (HTTP/HTTPS, dots, raw IP, '@' symbol, shorteners, risky TLD ...).
"""
import re
from urllib.parse import urlparse

BAD_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link", "icu", "buzz", "zip"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly"}


def parse(url):
    """Break the link into parts. Returns None if it cannot be read."""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    try:
        p = urlparse(url)
        port = p.port
    except ValueError:
        return None
    if not p.hostname:
        return None
    parts = p.hostname.lower().split(".")
    # rvce.edu.in and bbc.co.uk have a 3-part domain, most others have 2
    n = 3 if len(parts) > 2 and parts[-2] in ("co", "ac", "edu", "gov", "org", "com", "net") else 2
    n = min(n, len(parts))
    return {"url": url, "scheme": p.scheme, "host": ".".join(parts), "port": port,
            "netloc": p.netloc, "path": (p.path + "?" + p.query).lower(),
            "subs": parts[:-n], "domain": ".".join(parts[-n:]), "tld": parts[-1], "label": parts[-n]}


def check_structure(u):
    """Return a list of red flags: (name, points, reason, category)."""
    flags = []

    def add(name, points, why):
        flags.append((name, points, why, "Structure"))

    if u["scheme"] == "http":
        add("No HTTPS", 10, "Connection is not encrypted (HTTP, not HTTPS)")
    if re.fullmatch(r"[\d.]+", u["host"]):
        add("IP address host", 30, "Uses a raw IP address instead of a website name")
    if "@" in u["netloc"]:
        add("'@' symbol", 25, "Contains '@' - browsers ignore everything before it")
    if len(u["url"]) > 75:
        add("Long URL", 8, f"{len(u['url'])} characters long - hides the real destination")
    if len(u["subs"]) >= 3:
        add("Many subdomains", 12, f"{len(u['subs'])} subdomain levels (too many dots)")
    if "-" in u["label"]:
        add("Hyphen in domain", 8, "Hyphens are common in fake brand domains")
    if u["tld"] in BAD_TLDS:
        add("Risky TLD", 15, f"'.{u['tld']}' is heavily abused by scam sites")
    if u["domain"] in SHORTENERS:
        add("URL shortener", 15, "Short link hides the real destination")
    if u["port"] not in (None, 80, 443):
        add("Unusual port", 10, f"Uses non-standard port {u['port']}")
    if re.search(r"\.(exe|apk|bat|scr|msi)(\?|$)", u["path"]):
        add("Risky download", 20, "Link downloads an executable file")
    return flags
