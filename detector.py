"""
Phishing URL Detector - core analysis engine.

Pure standard-library, fully offline: it NEVER visits the URL. It only inspects
the text of the link (structure, domain, HTTPS, keywords, brand look-alikes)
and produces a 0-100 risk score from weighted heuristics.
"""
from __future__ import annotations

import math
import re
import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlparse, unquote

# --------------------------------------------------------------------------- #
# Knowledge base (extend these freely)
# --------------------------------------------------------------------------- #
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "log-in", "verify", "verification", "account", "update",
    "secure", "security", "banking", "confirm", "password", "passwd", "billing",
    "invoice", "wallet", "suspend", "unlock", "recover", "validate", "authenticate",
    "webscr", "support", "helpdesk", "refund", "prize", "reward", "kyc", "otp",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work", "zip",
    "mov", "loan", "country", "kim", "men", "party", "review", "stream", "gdn",
    "icu", "cyou", "monster", "buzz", "rest", "support",
}

# Two-part public suffixes so "bank.co.in" is parsed correctly (no external deps).
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "net.in", "org.in", "gov.in",
    "ac.in", "com.au", "net.au", "org.au", "co.jp", "co.nz", "com.br", "com.cn",
    "co.za", "com.sg", "com.hk", "com.mx", "co.kr",
}

# brand -> genuine registered domains
BRANDS = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.co.in"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com"},
    "dropbox": {"dropbox.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "flipkart": {"flipkart.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"},
    "irctc": {"irctc.co.in"},
}
TRUSTED_DOMAINS = set().union(*BRANDS.values())

# --------------------------------------------------------------------------- #
# Data classes
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    rule: str
    points: int
    detail: str

    @property
    def severity(self) -> str:
        if self.points < 0:
            return "good"
        if self.points >= 20:
            return "high"
        if self.points >= 10:
            return "medium"
        return "low"


@dataclass
class AnalysisResult:
    url: str
    score: int
    verdict: str
    findings: list[Finding] = field(default_factory=list)
    features: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "http://" + raw  # no scheme given -> treat as plain http
        return raw
    return raw


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        # also catch decimal/hex encoded IPs like http://3232235777/ or 0xC0A80001
        return bool(re.fullmatch(r"\d{8,10}|0x[0-9a-fA-F]{6,8}", host))


def split_domain(host: str) -> tuple[str, str, str]:
    """Return (subdomain, registered_label, suffix) for a hostname."""
    parts = host.lower().split(".")
    if len(parts) < 2:
        return "", host.lower(), ""
    suffix_len = 2 if ".".join(parts[-2:]) in MULTI_PART_SUFFIXES else 1
    if len(parts) <= suffix_len:
        return "", parts[0], ".".join(parts[1:])
    suffix = ".".join(parts[-suffix_len:])
    label = parts[-suffix_len - 1]
    sub = ".".join(parts[: -suffix_len - 1])
    return sub, label, suffix


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in counts.values())


def edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def deobfuscate(label: str) -> str:
    """Undo common look-alike tricks: paypa1 -> paypal, rnicrosoft -> microsoft."""
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "$": "s"})
    return label.translate(table).replace("rn", "m").replace("vv", "w")


# --------------------------------------------------------------------------- #
# Main analysis
# --------------------------------------------------------------------------- #
def analyze_url(raw_url: str) -> AnalysisResult:
    findings: list[Finding] = []

    def add(rule: str, points: int, detail: str) -> None:
        findings.append(Finding(rule, points, detail))

    url = normalize_url(raw_url)
    had_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_url.strip()))

    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        return AnalysisResult(raw_url, 70, "Likely phishing",
                              [Finding("Malformed URL", 70, "URL could not be parsed.")])

    if not host:
        return AnalysisResult(raw_url, 50, "Suspicious",
                              [Finding("No hostname", 50, "Could not find a domain in this URL.")])

    path_query = unquote(p.path + ("?" + p.query if p.query else ""))
    full_lower = (host + path_query).lower()
    host_is_ip = is_ip(host)
    sub, label, suffix = split_domain(host) if not host_is_ip else ("", host, "")
    registered = f"{label}.{suffix}" if suffix else label
    sub_parts = [s for s in sub.split(".") if s]
    trusted = registered in TRUSTED_DOMAINS

    # 1. Transport security
    if p.scheme == "https":
        pass
    elif p.scheme == "http":
        add("No HTTPS", 15, "Uses plain HTTP; data (like passwords) is sent unencrypted."
            + ("" if had_scheme else " (No scheme was given, so HTTP was assumed.)"))
    else:
        add("Unusual scheme", 15, f"Scheme '{p.scheme}' is not normal for web links.")

    # 2. Host is a raw IP
    if host_is_ip:
        add("IP address as host", 30, "Legitimate sites almost always use a domain name, not a raw IP.")

    # 3. '@' trick
    if "@" in p.netloc:
        add("'@' in URL", 20, "Everything before '@' is ignored by browsers, so the real host is hidden.")

    # 4. Length
    n = len(url)
    if n > 120:
        add("Very long URL", 12, f"{n} characters; long URLs often hide the real destination.")
    elif n > 75:
        add("Long URL", 8, f"{n} characters (over 75).")

    # 5. Subdomain depth
    if len(sub_parts) >= 3:
        add("Excessive subdomains", 12, f"{len(sub_parts)} subdomain levels in '{host}'.")

    # 6. Hyphens / digits in domain
    if label.count("-") >= 2:
        add("Many hyphens in domain", 8, f"'{label}' has {label.count('-')} hyphens.")
    if label and not host_is_ip:
        digit_ratio = sum(c.isdigit() for c in label) / len(label)
        if digit_ratio > 0.3 and len(label) >= 5:
            add("Digit-heavy domain", 8, f"{digit_ratio:.0%} of '{label}' are digits.")

    # 7. Punycode / non-ASCII (IDN homograph)
    if "xn--" in host or not host.isascii():
        add("Punycode / non-ASCII domain", 20,
            "Internationalised domains can mimic real brands with look-alike characters.")

    # 8. URL shorteners
    if registered in URL_SHORTENERS:
        add("URL shortener", 15, f"{registered} hides the final destination.")

    # 9. Risky TLD
    if suffix.split(".")[-1] in SUSPICIOUS_TLDS:
        add("Risky TLD", 12, f"'.{suffix}' is heavily abused by free/cheap phishing domains.")

    # 10. Keywords (skip on verified brand domains to avoid false positives)
    hits = sorted({k for k in SUSPICIOUS_KEYWORDS if k in full_lower})
    if hits and not trusted:
        pts = 6 if len(hits) == 1 else 12 if len(hits) == 2 else 18
        add("Phishing keywords", pts, "Found: " + ", ".join(hits))

    # 11. Brand impersonation / typosquatting
    if not trusted and not host_is_ip:
        flagged = False
        norm = deobfuscate(label)
        for brand, legit in BRANDS.items():
            if label == brand:
                continue  # e.g. paypal.xyz handled by the TLD rule
            if len(brand) >= 4 and (norm == brand or (label != brand and norm.replace("-", "") == brand)):
                add("Look-alike of known brand", 55,
                    f"'{label}' imitates '{brand}' (genuine: {', '.join(sorted(legit))}).")
                flagged = True
                break
            if len(brand) >= 5 and edit_distance(label, brand) == 1:
                add("Possible typosquatting", 35,
                    f"'{label}' is one character away from '{brand}'.")
                flagged = True
                break
        if not flagged:
            for brand, legit in BRANDS.items():
                if len(brand) >= 4 and brand in (sub + "." + label + "-" + path_query.split("?")[0]).lower() \
                        and brand != label:
                    where = "subdomain/domain" if brand in (sub + label) else "path"
                    add("Brand name in wrong place", 25,
                        f"'{brand}' appears in the {where}, but the real domain is '{registered}'.")
                    break

    # 12. Non-standard port
    if port and port not in (80, 443):
        add("Non-standard port", 10, f"Port {port} is unusual for normal websites.")

    # 13. Redirect tricks
    if "//" in p.path:
        add("Double slash in path", 8, "Possible embedded redirect.")
    if re.search(r"[?&=](https?%3a|https?:)", p.query, re.I) or re.search(r"https?://", p.path):
        add("URL inside URL", 10, "Contains another URL, often used for open-redirect abuse.")

    # 14. Encoding & randomness
    if url.count("%") >= 3:
        add("Heavy percent-encoding", 6, f"{url.count('%')} encoded characters.")
    if label and len(label) >= 12 and shannon_entropy(label) > 3.6 and not host_is_ip:
        add("Random-looking domain", 8,
            f"Entropy {shannon_entropy(label):.2f} suggests an auto-generated name.")

    # Positive signal
    if trusted and p.scheme == "https" and "@" not in p.netloc:
        add("Known legitimate domain", -20, f"'{registered}' is on the trusted brand list.")

    score = max(0, min(100, sum(f.points for f in findings)))
    verdict = ("Likely phishing" if score >= 60
               else "Suspicious" if score >= 30
               else "Likely safe")

    features = {
        "scheme": p.scheme, "host": host, "registered_domain": registered,
        "subdomain": sub or "-", "tld": suffix or "-", "path": p.path or "/",
        "url_length": n, "dots": host.count("."), "hyphens_in_host": host.count("-"),
        "digits_in_url": sum(c.isdigit() for c in url), "has_https": p.scheme == "https",
        "is_ip_host": host_is_ip, "has_at_symbol": "@" in p.netloc,
        "keyword_hits": len(hits),
    }
    findings.sort(key=lambda f: -f.points)
    return AnalysisResult(raw_url, score, verdict, findings, features)