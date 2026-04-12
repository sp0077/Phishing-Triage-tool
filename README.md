🎣 Phishing Triage Tool
SOC Analyst Portfolio Project — v2.0

A Python-based phishing email triage tool built as a SOC Analyst Tier 1/2 portfolio project. Parses .eml files, extracts IOCs, queries three threat intel APIs, scores risk with MITRE ATT&CK mapping, generates professional PDF reports, and maintains a persistent SQLite case history — exactly what a real SOC analyst does every day.

Features
Core Analysis

Email parsing — headers, SPF/DKIM/DMARC, URLs, IPs, attachments, domain mismatch detection
Threat intel enrichment — VirusTotal, AbuseIPDB, URLScan.io (all free API tiers)
Risk scoring engine — 15+ weighted signals, 0-100 score → Low / Medium / High / Critical
MITRE ATT&CK mapping — auto-maps findings to technique IDs (T1566, T1003, T1036, etc.)
PDF report generation — professional analyst-grade incident report with verdict and remediation steps

Case Management (v2.0)

SQLite case log — every triage auto-saved with case ID, score, severity, IOC counts
Analyst notes — add and edit observations per case, stored in the database
Case history tab — searchable, filterable table of all past triages
Re-download PDFs — access any past report directly from the history tab
Dashboard stats — total cases, average risk score, severity breakdown in sidebar

Detection Signals

SPF / DKIM / DMARC failures
From vs Reply-To domain mismatch
Malicious / suspicious URLs (VirusTotal + URLScan)
Malicious / suspicious IPs (VirusTotal + AbuseIPDB)
Malicious attachments and executable file types
Urgency and credential-harvesting keywords
Free email provider posing as business
URL shorteners hiding destination
High-risk TLDs (.xyz, .top, .click, .tk)
Missing Message-ID header
HTML-only email body
High URL count

___________________________________________________________________________________________________________________________________________________________________

Quick Start
bash# 1. Clone the repo
git clone https://github.com/YOUR_USERNAME/phishing-triage-tool
cd phishing-triage-tool

# 2. Install dependencies
pip install -r requirements.txt

# 3. Copy config template and add your API keys
cp config.example.py config.py
# Edit config.py with your keys

# 4. Create required folders
mkdir data
mkdir reports

# 5. Run the app
streamlit run app.py
Open http://localhost:8501 in your browser.
___________________________________________________________________________________________________________________________________________________________________

API Keys (all free)
SourceSign upFree limitVirusTotalvirustotal.com/gui/join-us4 req/minAbuseIPDBabuseipdb.com/register1000 req/dayURLScan.iourlscan.io/user/signup100 req/day
Copy config.example.py to config.py and fill in your keys. The config.py file is gitignored and will never be pushed to GitHub.

Project Structure
phishing-triage-tool/
├── app.py                    # Streamlit UI — triage + case history tabs
├── config.py                 # API keys & settings (gitignored)
├── config.example.py         # Template — safe to commit
├── requirements.txt
├── core/
│   ├── email_parser.py       # .eml parsing, IOC extraction
│   ├── threat_intel.py       # API queries (VT, AbuseIPDB, URLScan)
│   ├── scorer.py             # Weighted risk scoring engine
│   ├── report_generator.py   # PDF report generation
│   └── case_log.py           # SQLite case database (v2.0)
├── data/
│   └── cases.db              # SQLite database (auto-created)
├── samples/
│   └── sample_phishing.eml   # Test email with known-bad indicators
└── reports/                  # Generated PDF reports

___________________________________________________________________________________________________________________________________________________________________

How It Works
.eml file
    |
Email Parser        -> extracts headers, URLs, IPs, attachments, auth results
    |
Threat Intel APIs   -> VirusTotal · AbuseIPDB · URLScan.io
    |
Scoring Engine      -> 15+ signals, weighted 0-100, MITRE mapping
    |
PDF Report          -> professional incident report with verdict
    |
SQLite Case Log     -> persistent history with analyst notes

Sample Output
Upload samples/sample_phishing.eml to test. The sample contains:

SPF / DKIM / DMARC failures
Mismatched From / Reply-To domains
Suspicious phishing URLs
Executable attachment (.exe)
Urgency and credential-harvesting keywords

Expected result: Critical severity, score ~90/100

MITRE ATT&CK Coverage
IDTechniqueT1566.002Phishing: Spearphishing LinkT1566.001Phishing: Spearphishing AttachmentT1204.002User Execution: Malicious FileT1598Phishing for InformationT1036MasqueradingT1071Application Layer Protocol

Resume Bullet

"Built a Python phishing triage tool that parses .eml files, queries VirusTotal, AbuseIPDB and URLScan.io APIs, scores IOC risk 0-100 across 15+ weighted signals mapped to MITRE ATT&CK, generates analyst PDF reports, and maintains a SQLite case log with full triage history — reducing manual triage steps by ~80%."


Changelog
v2.0

Added SQLite case log — persistent triage history with case IDs
Added analyst notes — editable per case, stored in DB
Added Case History tab — searchable, filterable, with PDF re-download
Added dashboard stats in sidebar — total cases, avg score, severity breakdown
Added 5 new detection signals — URL shorteners, risky TLDs, free providers, missing Message-ID
Fixed VirusTotal GUI links — now correctly uses base64url encoding
Fixed unicode encoding issues in PDF generation
Fixed URL deduplication in scorer

v1.0

Initial release — email parsing, threat intel, scoring, PDF report


Roadmap

 Batch mode — analyse entire folders of .eml files at once
 Sigma rule auto-generation — output detection rules per case
 Email header hop timeline — visualise relay path
 WHOIS enrichment — sender domain registration data
 Slack / Teams webhook — push high-severity alerts automatically
 GreyNoise integration — distinguish mass scanners from targeted attacks

Feedback and contributions welcome — open an issue or reach out on LinkedIn.

Built as a SOC Analyst Tier 1 portfolio project. All analysis is performed in an isolated environment against non-production systems.
