# 🛡️ PhishGuard — Phishing URL Detector

A Python-based cybersecurity web application that analyzes URLs and identifies potentially suspicious or phishing websites using rule-based heuristic analysis.

🔴 **Live Demo:** [Launch PhishGuard](https://phishguard-samm.streamlit.app/)  
📂 **GitHub Repository:** [samm-16/PhishGuard](https://github.com/samm-16/PhishGuard)

---

## 📌 About the Project

PhishGuard is a web-based phishing URL detection tool designed to help users identify potentially malicious links before interacting with them.

The application analyzes URL patterns, domain characteristics, HTTPS status, suspicious keywords, and other risk indicators to calculate a risk score and provide a verdict.

The application performs offline heuristic analysis. It does not open or visit the submitted URLs.

## ✨ Features

- **Single URL Scan:** Analyze an individual URL and receive a risk score.
- **Batch URL Scan:** Scan multiple URLs together.
- **Risk Classification:** Categorizes URLs into three risk levels:
  - 🟢 0–29: Likely Safe
  - 🟠 30–59: Suspicious
  - 🔴 60–100: Likely Phishing
- **Risk Score Analysis:** Provides indicators contributing to the risk score.
- **Dashboard:** Displays scan statistics and flagged URLs.
- **Scan History:** Review previous scan results.
- **Interactive Risk Gauge:** Visual representation of URL risk.
- **Report Generation:** Generate reports from scan results.
- **How It Works:** Explains the detection methodology.
- **Privacy-Focused Analysis:** Submitted URLs are analyzed without opening them.

## 🖥️ Screenshots

### Application Interface

<!-- Add your actual screenshots in a screenshots folder and update these paths. -->

| Dashboard | URL Scanner |
|---|---|
| `"C:\Users\samruddhi\OneDrive\Pictures\Screenshots\phishguarddashboard.png"` | 

| Batch Scan | Scan History |
|---|---|
| `"C:\Users\samruddhi\OneDrive\Pictures\Screenshots\batchscan1.png"` | `"C:\Users\samruddhi\OneDrive\Pictures\Screenshots\batchscan2.png"` |

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application and detection logic |
| Streamlit | Web application interface |
| Heuristic Analysis | URL risk detection |
| Pandas (if used) | Data processing |
| Plotly (if used) | Interactive visualizations |

## 📂 Project Structure

```text
PhishGuard/
│
├── app.py
├── detector.py
├── gauge.py
├── history.py
├── report.py
├── requirements.txt
├── README.md
│
└── screenshots/
    ├── dashboard.png
    ├── url-scanner.png
    ├── batch-scan.png
    └── history.png
```

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.10 or later
- Git
- pip

### 1. Clone the repository

```bash
git clone https://github.com/samm-16/PhishGuard.git
```

### 2. Navigate to the project directory

```bash
cd PhishGuard
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

**Windows:**

```bash
venv\Scripts\activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the application

```bash
streamlit run app.py
```

The application will open in your browser at:

```text
http://localhost:8501
```

## 🔍 Detection Methodology

PhishGuard uses rule-based heuristic analysis to evaluate suspicious URL characteristics.

Potential risk indicators include:

- Suspicious URL patterns
- Look-alike domain names
- Phishing-related keywords
- HTTPS status
- Suspicious domain characteristics
- Risk-associated top-level domains

The detector combines these indicators to produce a risk score between 0 and 100.

## 🧪 Example Test Cases

| URL | Purpose |
|---|---|
| `https://google.com` | Test a commonly legitimate domain |
| `https://paypa1.com/signin?verify=account` | Test a look-alike domain |
| `http://paypal.com.secure-update.xyz/login` | Test a suspicious URL structure |

These are test examples. Actual classifications depend on the implemented detection rules.

## ⚠️ Limitations

- PhishGuard is a heuristic-based detector and may produce false positives or false negatives.
- A low risk score does not guarantee that a URL is safe.
- HTTPS alone does not establish that a website is legitimate.
- The tool does not replace professional cybersecurity analysis or browser security protections.

## 🎯 Project Objective

The objective of PhishGuard is to demonstrate practical cybersecurity concepts, Python application development, heuristic analysis, and the development and deployment of an interactive security tool.

## 🚀 Deployment

PhishGuard is deployed using Streamlit Community Cloud.

🌐 **Live Application:** [https://phishguard-samm.streamlit.app/](https://phishguard-samm.streamlit.app/)

## 👩‍💻 Developer

**Samruddhi Sudhir Shirke**

BSc Computer Science Student | Aspiring Software Developer | Aspiring Data Scientist

GitHub: [@samm-16](https://github.com/samm-16)

---

⭐ If you find this project interesting, consider giving the repository a star!
