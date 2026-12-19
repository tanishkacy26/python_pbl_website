"""
MEMBER 3 : Risk Scoring Engine   (scorer.py)
Name : ______________________   USN : ______________
Job  : Collect the flags from Member 1 and 2, add the points into a 0-100
       score, pick the verdict and write plain-English reasons.
"""
import math
from structure_check import parse, check_structure
from brand_check import check_brand


def scan(url):
    u = parse(url)
    if u is None:
        flags = [("Malformed URL", 40, "The link could not be read as a web address", "Structure")]
        u = {"scheme": "", "host": url.strip()[:40], "domain": ""}
    else:
        flags = check_structure(u) + check_brand(u)
    flags.sort(key=lambda f: -f[1])                         # biggest risk first

    total = sum(f[1] for f in flags)
    score = round(100 * (1 - math.exp(-total / 60)))        # squeeze points into 0-100
    verdict = "DANGEROUS" if score >= 60 else "SUSPICIOUS" if score >= 30 else "SAFE"
    return {"url": url.strip(), "host": u["host"], "domain": u["domain"],
            "protocol": u["scheme"].upper(), "score": score, "verdict": verdict,
            "total": total, "flags": flags,
            "reasons": [f"+{p} points: {why}" for _, p, why, _ in flags]}
