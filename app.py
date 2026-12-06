"""PhishGuard - professional phishing URL analysis dashboard.   Run:  streamlit run app.py"""
from __future__ import annotations

import html
from datetime import datetime

import altair as alt
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from detector import analyze_url
from gauge import gauge_html
from history import add_to_history, clear_history, load_history
from report import (MAX_URLS, VERDICT_ORDER, clean_urls, result_to_row, rule_counts,
                    scan_urls, score_distribution, summarize, to_csv, verdict_counts)

st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="wide")

# --------------------------------------------------------------------------- #
# Look & feel
# --------------------------------------------------------------------------- #
VERDICT_COLORS = {"Likely safe": "#22c55e", "Suspicious": "#f59e0b", "Likely phishing": "#ef4444"}
BIN_COLORS = ["#22c55e", "#84cc16", "#f59e0b", "#f97316", "#ef4444"]
SEV_COLORS = {"high": "#ef4444", "medium": "#f59e0b", "low": "#eab308", "good": "#22c55e"}
ACTIONS = {
    "Likely safe": "No strong phishing signals found. Still check the address bar before entering any credentials.",
    "Suspicious": "Treat with caution. Don't enter passwords or payment details; open the official site by typing its address yourself.",
    "Likely phishing": "Do not open this link or enter any information. Report it to your IT/security team or to the impersonated brand.",
}
SAMPLES = {
    "Legitimate: Google": "https://www.google.com/search?q=streamlit",
    "Fake PayPal (look-alike)": "https://paypa1.com/signin?verify=account",
    "Brand in subdomain": "http://paypal.com.secure-update.xyz/login",
    "IP address + login": "http://192.168.10.5/login/verify-account.php",
    "@ trick": "https://google.com@evil-site.top/login",
    "Punycode": "https://xn--pypal-4ve.com/",
}

st.markdown("""<style>
.block-container{padding-top:2rem;max-width:1150px}
.pg-hero{padding:1.3rem 1.6rem;border-radius:18px;margin-bottom:1.1rem;border:1px solid rgba(148,163,184,.2);
background:linear-gradient(120deg,rgba(99,102,241,.28),rgba(14,165,233,.16) 55%,rgba(236,72,153,.16))}
.pg-hero h1{margin:0;font-size:2.1rem;line-height:1.2}
.pg-hero p{margin:.35rem 0 0;opacity:.8}
.pg-badge{display:inline-block;padding:.25rem .8rem;border-radius:999px;font-weight:700;font-size:.95rem}
.pg-url{font-family:ui-monospace,Consolas,monospace;font-size:.85rem;padding:.55rem .75rem;border-radius:10px;
background:rgba(148,163,184,.12);word-break:break-all;margin:.6rem 0}
.pg-action{padding:.7rem .9rem;border-radius:12px;background:rgba(148,163,184,.1);margin-top:.6rem;font-size:.95rem}
.pg-flag{display:flex;align-items:center;gap:1rem;padding:.7rem 1rem;border-radius:12px;margin-bottom:.5rem;
border:1px solid rgba(148,163,184,.22);border-left-width:5px}
.pg-flag-title{font-weight:700}
.pg-flag-detail{font-size:.88rem;opacity:.8}
.pg-pts{margin-left:auto;font-weight:800;font-size:1.05rem;white-space:nowrap}
[data-testid="stMetric"]{background:rgba(148,163,184,.1);border:1px solid rgba(148,163,184,.2);
padding:.8rem 1rem;border-radius:14px}
button[kind="primary"],button[data-testid="stBaseButton-primary"]{background:linear-gradient(120deg,#6366f1,#0ea5e9);border:none}
</style>""", unsafe_allow_html=True)

st.markdown("""<div class="pg-hero"><h1>🛡️ PhishGuard</h1>
<p>Phishing URL detection using URL patterns, domain traits, HTTPS status and heuristic scoring.
Links are <b>never opened</b>: all analysis is offline.</p></div>""", unsafe_allow_html=True)

# --------------------------------------------------------------------------- #
# State & helpers
# --------------------------------------------------------------------------- #
if "history" not in st.session_state:
    st.session_state["history"] = load_history()


def record(df: pd.DataFrame, source: str) -> None:
    st.session_state["history"] = add_to_history(st.session_state["history"], df, source)


def badge(verdict: str) -> str:
    c = VERDICT_COLORS.get(verdict, "#94a3b8")
    return (f'<span class="pg-badge" style="background:{c}22;color:{c};border:1px solid {c}66">'
            f'{html.escape(verdict)}</span>')


def flag_card(f) -> str:
    color = SEV_COLORS[f.severity]
    sign = f"+{f.points}" if f.points > 0 else str(f.points)
    return (f'<div class="pg-flag" style="border-left-color:{color}"><div>'
            f'<div class="pg-flag-title">{html.escape(f.rule)}</div>'
            f'<div class="pg-flag-detail">{html.escape(f.detail)}</div></div>'
            f'<div class="pg-pts" style="color:{color}">{sign}</div></div>')


def show_gauge(score: int, verdict: str) -> None:
    try:
        components.html(gauge_html(score, verdict), height=235)
    except Exception:  # fallback if the HTML component is unavailable
        st.metric("Risk score", f"{score} / 100")
        st.progress(score / 100)


def kpis(df: pd.DataFrame) -> None:
    s = summarize(df)
    cols = st.columns(5)
    cols[0].metric("Scanned", s["total"])
    cols[1].metric("🔴 Phishing", s["phishing"])
    cols[2].metric("🟠 Suspicious", s["suspicious"])
    cols[3].metric("🟢 Safe", s["safe"])
    cols[4].metric("Avg score", s["avg_score"])
    st.caption(f"{s['flagged_pct']}% of scanned URLs were flagged (suspicious or phishing).")


def render_charts(df: pd.DataFrame) -> None:
    c1, c2 = st.columns(2)
    vc = verdict_counts(df)
    vdf = pd.DataFrame({"Verdict": vc.index.tolist(), "Count": vc.values.tolist()})
    with c1:
        st.markdown("**Verdict breakdown**")
        st.altair_chart(
            alt.Chart(vdf).mark_arc(innerRadius=55).encode(
                theta=alt.Theta("Count:Q"),
                color=alt.Color("Verdict:N", legend=alt.Legend(orient="bottom", title=None),
                                scale=alt.Scale(domain=VERDICT_ORDER,
                                                range=[VERDICT_COLORS[v] for v in VERDICT_ORDER])),
                tooltip=["Verdict:N", "Count:Q"],
            ).properties(height=260))
    sd = score_distribution(df)
    sdf = pd.DataFrame({"Score range": sd.index.tolist(), "Scans": sd.values.tolist()})
    with c2:
        st.markdown("**Risk score distribution**")
        st.altair_chart(
            alt.Chart(sdf).mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4).encode(
                x=alt.X("Score range:N", sort=None, title=None),
                y=alt.Y("Scans:Q", title=None, axis=alt.Axis(tickMinStep=1)),
                color=alt.Color("Score range:N", legend=None,
                                scale=alt.Scale(domain=sdf["Score range"].tolist(), range=BIN_COLORS)),
                tooltip=["Score range:N", "Scans:Q"],
            ).properties(height=260))
    rc = rule_counts(df)
    if not rc.empty:
        rdf = pd.DataFrame({"Red flag": rc.index.tolist(), "Scans": rc.values.tolist()})
        st.markdown("**Most common red flags**")
        st.altair_chart(
            alt.Chart(rdf).mark_bar(color="#6366f1", cornerRadiusTopRight=4, cornerRadiusBottomRight=4).encode(
                y=alt.Y("Red flag:N", sort="-x", title=None),
                x=alt.X("Scans:Q", title=None, axis=alt.Axis(tickMinStep=1)),
                tooltip=["Red flag:N", "Scans:Q"],
            ).properties(height=max(120, 30 * len(rdf))))


def results_table(df: pd.DataFrame, columns: list[str] | None = None) -> None:
    view = df[columns] if columns else df
    st.dataframe(
        view, hide_index=True,
        column_config={"Score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d")},
    )


# --------------------------------------------------------------------------- #
# Tabs
# --------------------------------------------------------------------------- #
tab_scan, tab_batch, tab_dash, tab_hist, tab_about = st.tabs(
    ["🔍 Scan URL", "📂 Batch scan", "📊 Dashboard", "🕘 History", "ℹ️ How it works"])

# ---------------------------- Single URL ---------------------------------- #
with tab_scan:
    sample = st.selectbox("Try an example", ["-"] + list(SAMPLES))
    url = st.text_input("Paste a URL", value=SAMPLES.get(sample, ""), placeholder="https://example.com/login")

    if st.button("Analyze", type="primary"):
        if url.strip():
            res = analyze_url(url.strip())
            st.session_state["last"] = res
            record(pd.DataFrame([result_to_row(url.strip(), res)]), "Single")
        else:
            st.warning("Enter a URL first.")

    res = st.session_state.get("last")
    if res is not None:
        left, right = st.columns([1, 1.15])
        with left:
            show_gauge(res.score, res.verdict)
        with right:
            st.markdown(badge(res.verdict), unsafe_allow_html=True)
            st.markdown(f'<div class="pg-url">{html.escape(res.url)}</div>', unsafe_allow_html=True)
            m1, m2, m3 = st.columns(3)
            m1.metric("Red flags", sum(1 for f in res.findings if f.points > 0))
            m2.metric("HTTPS", "Yes" if res.features.get("has_https") else "No")
            m3.metric("Length", res.features.get("url_length", 0))
            st.markdown(f'<div class="pg-action">{html.escape(ACTIONS[res.verdict])}</div>',
                        unsafe_allow_html=True)

        st.subheader("Why this score?")
        if res.findings:
            st.markdown("".join(flag_card(f) for f in res.findings), unsafe_allow_html=True)
        else:
            st.success("No suspicious patterns found.")

        with st.expander("Extracted features"):
            st.dataframe(pd.DataFrame({"Feature": list(res.features), "Value": [str(v) for v in res.features.values()]}),
                         hide_index=True)

# ---------------------------- Batch --------------------------------------- #
with tab_batch:
    st.write(f"One URL per line, or upload a .txt/.csv (first column = URL). Duplicates are removed; "
             f"max {MAX_URLS} URLs per scan.")
    text = st.text_area("URLs", height=150, placeholder="https://example.com\nhttp://paypa1.com/login")
    up = st.file_uploader("Or upload a file", type=["txt", "csv"])

    lines = text.splitlines()
    if up is not None:
        lines += [l.split(",")[0] for l in up.getvalue().decode("utf-8", "ignore").splitlines()]

    if st.button("Scan all", type="primary"):
        if clean_urls(lines):
            bdf = scan_urls(lines)
            st.session_state["batch_df"] = bdf
            record(bdf, "Batch")
        else:
            st.warning("Add at least one URL first.")

    bdf = st.session_state.get("batch_df")
    if bdf is not None and not bdf.empty:
        st.subheader("Batch results")
        kpis(bdf)
        render_charts(bdf)

        pick = st.multiselect("Filter by verdict", VERDICT_ORDER, default=VERDICT_ORDER, key="batch_filter")
        results_table(bdf[bdf["Verdict"].isin(pick)])

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        d1, d2 = st.columns(2)
        d1.download_button("⬇️ Full report (CSV)", to_csv(bdf), f"phishguard_report_{stamp}.csv", "text/csv")
        flagged = bdf[bdf["Verdict"] != "Likely safe"]
        d2.download_button("⬇️ Flagged only (CSV)", to_csv(flagged), f"phishguard_flagged_{stamp}.csv",
                           "text/csv", disabled=flagged.empty)

# ---------------------------- Dashboard ----------------------------------- #
with tab_dash:
    hist = st.session_state["history"]
    if hist.empty:
        st.info("No scans yet. Scan a URL or a batch and your overall dashboard will appear here.")
    else:
        st.caption("Overview of **all** scans in your history.")
        kpis(hist)
        render_charts(hist)

        st.markdown("**Risk score of your last 50 scans**")
        st.area_chart(hist["Score"].astype(int).tail(50).reset_index(drop=True), color="#6366f1")

        risky = hist[hist["Verdict"] != "Likely safe"]
        domains = risky["Registered domain"].replace("", pd.NA).dropna().value_counts().head(8)
        if not domains.empty:
            st.markdown("**Most-flagged domains**")
            ddf = pd.DataFrame({"Domain": domains.index.tolist(), "Flagged scans": domains.values.tolist()})
            st.dataframe(ddf, hide_index=True)

# ---------------------------- History ------------------------------------- #
with tab_hist:
    hist = st.session_state["history"]
    if hist.empty:
        st.info("Your scan history is empty.")
    else:
        f1, f2, f3 = st.columns([1.2, 1, 1.4])
        verdicts = f1.multiselect("Verdict", VERDICT_ORDER, default=VERDICT_ORDER, key="hist_verdict")
        sources = f2.multiselect("Source", ["Single", "Batch"], default=["Single", "Batch"], key="hist_source")
        query = f3.text_input("Search URL / domain", key="hist_query")

        view = hist[hist["Verdict"].isin(verdicts) & hist["Source"].isin(sources)]
        if query.strip():
            view = view[view["URL"].astype(str).str.contains(query.strip(), case=False, regex=False, na=False)]
        view = view.iloc[::-1]  # newest first
        st.caption(f"Showing {len(view)} of {len(hist)} saved scans (newest first).")
        results_table(view, ["Scanned at", "URL", "Score", "Verdict", "Top reason", "Source"])

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        st.download_button("⬇️ Download history (CSV)", to_csv(hist.iloc[::-1]),
                           f"phishguard_history_{stamp}.csv", "text/csv")

        with st.expander("Danger zone"):
            sure = st.checkbox("I understand this permanently deletes all saved scans")
            if st.button("Delete history", disabled=not sure):
                st.session_state["history"] = clear_history()
                st.rerun()

# ---------------------------- About --------------------------------------- #
with tab_about:
    st.markdown("""
**Scoring:** each rule adds risk points (capped at 100). 0-29 *Likely safe*, 30-59 *Suspicious*, 60+ *Likely phishing*.

| Check | Why it matters |
|---|---|
| No HTTPS | Credentials sent unencrypted |
| IP address as host | Real sites use domain names |
| `@` in URL | Browser ignores text before `@`, hiding the real host |
| Long URL / many subdomains / hyphens | Used to bury or fake the real domain |
| Punycode / non-ASCII | Homograph attacks (`xn--`) |
| URL shorteners, risky TLDs | Hidden destination, cheap throwaway domains |
| Phishing keywords | `login`, `verify`, `update`, `kyc`... |
| Brand look-alikes / typosquatting | `paypa1.com`, `netflx.com`, `paypal.com.evil.xyz` |
| Port, redirects, encoding, entropy | Evasion tricks and auto-generated domains |

**Limits:** heuristics produce false positives and negatives and are not a replacement for
blocklists (e.g. Google Safe Browsing) or live reputation checks.

**Privacy:** scanned URLs are saved only on this machine in `scan_history.csv`. Delete them any time in the History tab.
""")

# ---------------------------- Sidebar (rendered last so counts are fresh) -- #
with st.sidebar:
    st.markdown("### 🛡️ PhishGuard")
    h = st.session_state["history"]
    st.metric("Total scans", len(h))
    st.metric("Flagged", int((h["Verdict"] != "Likely safe").sum()) if not h.empty else 0)
    st.markdown("---")
    st.markdown("**Risk bands**")
    st.markdown("🟢 0-29 Likely safe  \n🟠 30-59 Suspicious  \n🔴 60-100 Likely phishing")
    st.markdown("---")
    st.caption("Offline heuristic analysis. Links are never opened.")
