"""
config.py
Store your API keys here, or set them as environment variables.
Never commit this file with real keys to GitHub — add it to .gitignore.
"""

import os

API_KEYS = {
    # Get free key at: https://www.virustotal.com/gui/join-us
    "virustotal": "Your_VirusTotal_API_Key_Here",

    # Get free key at: https://www.abuseipdb.com/register
    "abuseipdb":  "Your_AbuseIPDB_API_Key_Here",

    # Get free key at: https://urlscan.io/user/signup
    "urlscan":    "Your_Urlscan_API_Key_Here",
}

# Default analyst name shown on reports
ANALYST_NAME = "Sarvesh Pandekar"

# Output directory for generated PDF reports
REPORT_OUTPUT_DIR = "reports"
