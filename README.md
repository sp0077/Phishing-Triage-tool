# 🎣 Phishing Triage Tool
### SOC Analyst Portfolio Project

A Python-based phishing email analyser that extracts IOCs, queries three threat intel APIs, scores risk, and generates a professional PDF triage report — exactly what a Tier 1/2 SOC analyst does every day.

---

## Features

- **Email parsing** — headers, SPF/DKIM/DMARC, URLs, IPs, attachments, domain mismatch detection
- **Threat intel** — VirusTotal, AbuseIPDB, URLScan.io (all free API tiers)
- **Risk scoring** — weighted signal engine, 0–100 score → Low / Medium / High / Critical
- **MITRE ATT&CK mapping** — auto-maps findings to technique IDs (T1566, T1003, etc.)
- **PDF report** — professional analyst-grade incident report, downloadable in-app
- **Streamlit UI** — clean web interface, no setup beyond pip install

---

## Quick Start

```bash
# 1. Clone the repo
git clone https://github.com/YOUR_USERNAME/phishing-triage-tool
cd phishing-triage-tool

# 2. Install dependencies
pip install -r requirements.txt

# 3. Add your API keys to config.py
#    Or set as environment variables:
export VT_API_KEY="your_virustotal_key"
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
export URLSCAN_API_KEY="your_urlscan_key"

# 4. Run the app
streamlit run app.py
```

Then open http://localhost:8501 in your browser.

---

## API Keys (all free)

| Source | Sign up | Rate limit |
|---|---|---|
| VirusTotal | virustotal.com/gui/join-us | 4 req/min |
| AbuseIPDB | abuseipdb.com/register | 1000 req/day |
| URLScan.io | urlscan.io/user/signup | 100 req/day |

---

## Project Structure

```
phishing-triage-tool/
├── app.py                   # Streamlit UI
├── config.py                # API keys & settings
├── requirements.txt
├── core/
│   ├── email_parser.py      # .eml parsing, IOC extraction
│   ├── threat_intel.py      # API queries (VT, AbuseIPDB, URLScan)
│   ├── scorer.py            # Risk scoring engine
│   └── report_generator.py  # PDF report generation
├── samples/
│   └── sample_phishing.eml  # Test email with known-bad indicators
└── reports/                 # Generated PDF reports saved here
```

---

## Sample Output

Upload `samples/sample_phishing.eml` to see the tool in action. The sample contains:
- SPF/DKIM/DMARC failures
- Mismatched From/Reply-To domains
- Suspicious URLs
- An executable attachment (`.exe`)
- Urgency and credential-harvesting keywords

Expected output: **Critical severity, score ~85/100**

---

## MITRE ATT&CK Coverage

| Technique | ID |
|---|---|
| Phishing: Spearphishing Link | T1566.002 |
| Phishing: Spearphishing Attachment | T1566.001 |
| User Execution: Malicious File | T1204.002 |
| Phishing for Information | T1598 |
| Masquerading | T1036 |
| Application Layer Protocol | T1071 |

---

## Resume Bullet

> *"Built a phishing triage tool in Python that parses .eml files, queries VirusTotal, AbuseIPDB, and URLScan.io APIs, auto-scores IOC risk (0–100) mapped to MITRE ATT&CK techniques, and generates structured analyst PDF reports — reducing manual triage steps by ~80%."*

---

## Planned Enhancements

- [ ] Batch analysis (folder of .eml files)
- [ ] Sigma rule auto-generation per case
- [ ] Historical case database (SQLite)
- [ ] Email header timeline visualisation
- [ ] Slack/Teams alert webhook integration

---

*Built as a SOC Analyst Tier 1/2 portfolio project. All analysis is performed in an isolated environment against non-production systems.*
