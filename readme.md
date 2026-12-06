# 🛡️ PhishGuard: Phishing URL Detector

Detect suspicious links using URL patterns, domain characteristics, HTTPS status, and heuristic scoring.
**Python · Streamlit · URL analysis**

The tool analyses the *text* of a URL only. It never connects to the link, so it is safe to use on malicious URLs.

## Features
- 0-100 risk score with a verdict: Likely safe / Suspicious / Likely phishing
- Explainable results: every triggered rule shows its points and reason
- 15+ checks: HTTPS, IP host, `@` trick, length, subdomain depth, hyphens, punycode, shorteners, risky TLDs, keywords, brand look-alikes and typosquatting, ports, redirects, encoding, entropy
- Batch scan (paste or upload) with CSV export
- Zero third-party dependencies in the engine (standard library only)

## Run
```bash
pip install -r requirements.txt
streamlit run app.py
```

## Test
```bash
pip install pytest && pytest
```

## Structure
```
detector.py        # analysis engine (analyze_url)
app.py             # Streamlit UI
tests/             # unit tests
```

## How scoring works
Each rule adds weighted points (trusted brand domains subtract points). Total is capped at 100:
0-29 Likely safe, 30-59 Suspicious, 60+ Likely phishing.

## Limitations & future work
- Heuristics only: expect some false positives/negatives
- Ideas: WHOIS domain age, Safe Browsing / PhishTank lookups, SSL certificate inspection, a scikit-learn model trained on the UCI Phishing Websites dataset, a browser extension