"""Scan history: kept in the Streamlit session and saved to scan_history.csv next to the app."""
from __future__ import annotations

from pathlib import Path

import pandas as pd

from report import REPORT_COLUMNS

HISTORY_COLUMNS = REPORT_COLUMNS + ["Source"]
HISTORY_FILE = Path(__file__).with_name("scan_history.csv")
MAX_HISTORY = 2000


def empty_history() -> pd.DataFrame:
    return pd.DataFrame(columns=HISTORY_COLUMNS)


def load_history(path=None) -> pd.DataFrame:
    path = Path(path) if path else HISTORY_FILE
    try:
        if path.exists():
            df = pd.read_csv(path)
            for col in HISTORY_COLUMNS:
                if col not in df.columns:
                    df[col] = ""
            df = df[HISTORY_COLUMNS].copy()
            df["Score"] = pd.to_numeric(df["Score"], errors="coerce").fillna(0).astype(int)
            return df.tail(MAX_HISTORY).reset_index(drop=True)
    except Exception:
        pass  # corrupt/unreadable file -> start fresh
    return empty_history()


def save_history(df: pd.DataFrame, path=None) -> bool:
    try:
        df.to_csv(Path(path) if path else HISTORY_FILE, index=False)
        return True
    except Exception:
        return False  # e.g. read-only hosting; history still works for the session


def add_to_history(history: pd.DataFrame, new: pd.DataFrame, source: str, path=None) -> pd.DataFrame:
    if new is None or new.empty:
        return history
    new = new.copy()
    new["Source"] = source
    new = new.reindex(columns=HISTORY_COLUMNS)
    combined = new if history.empty else pd.concat([history, new], ignore_index=True)
    combined = combined.tail(MAX_HISTORY).reset_index(drop=True)
    save_history(combined, path)
    return combined


def clear_history(path=None) -> pd.DataFrame:
    try:
        p = Path(path) if path else HISTORY_FILE
        if p.exists():
            p.unlink()
    except Exception:
        pass
    return empty_history()
