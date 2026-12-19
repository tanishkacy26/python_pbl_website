"""
MEMBER 2 : Lookalike Brand & Keyword Detector   (brand_check.py)
Name : ______________________   USN : ______________
Job  : Compare the website name with top target brands to catch spelling
       tricks like 'paypa1' and 'gooogle', and flag urgent scam keywords.
"""
import re
from difflib import SequenceMatcher

OFFICIAL = {"google.com", "google.co.in", "googleapis.com", "paypal.com", "amazon.com",
            "amazon.in", "amazonaws.com", "sbi.co.in", "hdfcbank.com", "icicibank.com",
            "instagram.com", "facebook.com", "netflix.com", "paytm.com", "flipkart.com",
            "github.com", "github.io", "githubusercontent.com", "rvce.edu.in",
            "apple.com", "icloud.com", "microsoft.com", "live.com"}
BRANDS = ["google", "paypal", "amazon", "sbi", "hdfcbank", "icici", "instagram",
          "facebook", "netflix", "paytm", "flipkart", "github", "rvce", "apple", "microsoft"]
URGENT = ["urgent", "suspended", "expire", "blocked", "winner", "prize", "lottery",
          "claim", "bonus", "refund", "kyc"]
SENSITIVE = ["login", "signin", "verify", "secure", "account", "update", "confirm",
             "password", "banking", "wallet", "payment"]
LEET = str.maketrans("013457$", "oleasts")      # look-alike letters: 1 -> l, 0 -> o ...


def check_brand(u):
    """Return a list of red flags: (name, points, reason, category)."""
    flags = []

    def add(name, points, why):
        flags.append((name, points, why, "Brand"))

    if u["domain"] in OFFICIAL:                  # genuine site: nothing to check
        return flags
    if "xn--" in u["host"]:
        add("Punycode domain", 25, "Foreign-letter domain that may imitate a real brand")

    words = re.split(r"[-.]", u["host"].translate(LEET))     # 'paypa1-login' -> paypal, login
    for brand in BRANDS:
        real = next((d for d in OFFICIAL if d.startswith(brand)), brand + ".com")
        if brand in words or (len(brand) > 3 and any(w.startswith(brand) for w in words)):
            add("Brand impersonation", 30, f"Mimics '{real}' - this site is really '{u['domain']}'")
            break
        close = [w for w in words if len(brand) > 3 and len(w) > 3
                 and SequenceMatcher(None, w, brand).ratio() > 0.8]
        if close:
            add("Typosquatting", 32, f"Misspelling of '{real}' ('{close[0]}' looks like '{brand}')")
            break

    text = u["host"] + u["path"]
    urgent = [w for w in URGENT if w in text]
    if urgent:
        add("Urgent scam words", min(8 + 5 * len(urgent), 24), "Uses pressure words: " + ", ".join(urgent))
    risky = [w for w in SENSITIVE if w in text]
    if risky:
        add("Sensitive words", min(6 + 5 * len(risky), 22), "Contains login-type words: " + ", ".join(risky))
    return flags
