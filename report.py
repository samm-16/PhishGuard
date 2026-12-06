"""Batch scanning + reporting helpers (used by the dashboard and tests)."""
from __future__ import annotations

from datetime import datetime

import pandas as pd

from detector import analyze_url

VERDICT_ORDER = ["Likely safe", "Suspicious", "Likely phishing"]
SCORE_BINS = [(0, 19), (20, 39), (40, 59), (60, 79), (80, 100)]
MAX_URLS = 500
REPORT_COLUMNS = [
    "Scanned at", "URL", "Score", "Verdict", "Rules triggered", "Top reason",
    "All reasons", "Scheme", "Host", "Registered domain", "HTTPS", "URL length",
]


def clean_urls(lines: list[str]) -> list[str]:
    """Strip, drop blanks/header row, de-duplicate (keeps order)."""
    seen, out = set(), []
    for line in lines:
        u = line.strip().strip('"').strip("'")
        if not u or u.lower() in ("url", "urls", "link", "links"):
            continue
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def result_to_row(url: str, r, scanned_at: str | None = None) -> dict:
    """Turn an AnalysisResult into one report row."""
    risky = [f for f in r.findings if f.points > 0]
    return {
        "Scanned at": scanned_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "URL": url,
        "Score": r.score,
        "Verdict": r.verdict,
        "Rules triggered": len(risky),
        "Top reason": risky[0].rule if risky else "-",
        "All reasons": "; ".join(f.rule for f in risky) or "-",
        "Scheme": r.features.get("scheme", ""),
        "Host": r.features.get("host", ""),
        "Registered domain": r.features.get("registered_domain", ""),
        "HTTPS": r.features.get("has_https", False),
        "URL length": r.features.get("url_length", len(url)),
    }


def scan_urls(urls: list[str], max_urls: int = MAX_URLS) -> pd.DataFrame:
    scanned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rows = [result_to_row(u, analyze_url(u), scanned_at) for u in clean_urls(urls)[:max_urls]]
    df = pd.DataFrame(rows, columns=REPORT_COLUMNS)
    return df.sort_values("Score", ascending=False, ignore_index=True) if not df.empty else df


def summarize(df: pd.DataFrame) -> dict:
    n = len(df)
    counts = df["Verdict"].value_counts().to_dict() if n else {}
    return {
        "total": n,
        "safe": counts.get("Likely safe", 0),
        "suspicious": counts.get("Suspicious", 0),
        "phishing": counts.get("Likely phishing", 0),
        "avg_score": round(float(df["Score"].mean()), 1) if n else 0.0,
        "flagged_pct": round(100 * (n - counts.get("Likely safe", 0)) / n, 1) if n else 0.0,
    }


def verdict_counts(df: pd.DataFrame) -> pd.Series:
    return df["Verdict"].value_counts().reindex(VERDICT_ORDER, fill_value=0)


def score_distribution(df: pd.DataFrame) -> pd.Series:
    labels = [f"{lo}-{hi}" for lo, hi in SCORE_BINS]
    counts = [int(df["Score"].between(lo, hi).sum()) for lo, hi in SCORE_BINS]
    return pd.Series(counts, index=labels)


def rule_counts(df: pd.DataFrame, top: int = 10) -> pd.Series:
    s = df.loc[df["All reasons"] != "-", "All reasons"].str.split("; ").explode()
    return s.value_counts().head(top) if not s.empty else pd.Series(dtype=int)


def _csv_safe(value):
    """Stop spreadsheet formula injection: a cell starting with = + - @ would be run by Excel."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def to_csv(df: pd.DataFrame) -> bytes:
    safe = df.copy()
    for col in safe.select_dtypes(include="object").columns:
        safe[col] = safe[col].map(_csv_safe)
    return safe.to_csv(index=False).encode("utf-8")
