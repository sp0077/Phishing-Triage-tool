"""
threat_intel.py
Queries VirusTotal, AbuseIPDB, and URLScan.io APIs for IOC enrichment.
All API keys loaded from config.py or environment variables.
"""

import time
import requests
from config import API_KEYS

HEADERS_VT = {"x-apikey": API_KEYS["virustotal"]}
TIMEOUT = 15
def _vt_url_id(url: str) -> str:
    """VT GUI links use base64url(url) with no padding."""
    import base64
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

# ── VirusTotal ─────────────────────────────────────────────────────────────────

def check_url_virustotal(url: str) -> dict:
    """Submit URL to VT and get detection ratio."""
    if not API_KEYS["virustotal"]:
        return _no_key("VirusTotal")
    try:
        # Submit URL for analysis
        resp = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=HEADERS_VT,
            data={"url": url},
            timeout=TIMEOUT,
        )
        if resp.status_code != 200:
            return _error("VirusTotal", resp.status_code)

        analysis_id = resp.json()["data"]["id"]
        time.sleep(2)  # VT needs a moment to process

        # Get analysis result
        result = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=HEADERS_VT,
            timeout=TIMEOUT,
        ).json()

        stats = result.get("data", {}).get("attributes", {}).get("stats", {})
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values()) or 1

        return {
            "source":     "VirusTotal",
            "malicious":  malicious,
            "suspicious": suspicious,
            "total":      total,
            "ratio":      f"{malicious}/{total}",
            "verdict":    _vt_verdict(malicious, suspicious),
            "link":       f"https://www.virustotal.com/gui/url/{_vt_url_id(url)}",
        }
    except Exception as e:
        return _exception("VirusTotal", e)


def check_hash_virustotal(sha256: str) -> dict:
    """Look up a file hash on VirusTotal."""
    if not API_KEYS["virustotal"]:
        return _no_key("VirusTotal")
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers=HEADERS_VT,
            timeout=TIMEOUT,
        )
        if resp.status_code == 404:
            return {"source": "VirusTotal", "verdict": "Not found", "malicious": 0, "total": 0, "ratio": "0/0"}
        if resp.status_code != 200:
            return _error("VirusTotal", resp.status_code)

        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values()) or 1

        return {
            "source":     "VirusTotal",
            "malicious":  malicious,
            "suspicious": suspicious,
            "total":      total,
            "ratio":      f"{malicious}/{total}",
            "verdict":    _vt_verdict(malicious, suspicious),
            "link":       f"https://www.virustotal.com/gui/file/{sha256}",
        }
    except Exception as e:
        return _exception("VirusTotal", e)


def check_ip_virustotal(ip: str) -> dict:
    """Look up an IP on VirusTotal."""
    if not API_KEYS["virustotal"]:
        return _no_key("VirusTotal")
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers=HEADERS_VT,
            timeout=TIMEOUT,
        )
        if resp.status_code != 200:
            return _error("VirusTotal", resp.status_code)

        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        total     = sum(stats.values()) or 1

        return {
            "source":    "VirusTotal",
            "malicious": malicious,
            "total":     total,
            "ratio":     f"{malicious}/{total}",
            "verdict":   _vt_verdict(malicious, 0),
            "link":      f"https://www.virustotal.com/gui/ip-address/{ip}",
        }
    except Exception as e:
        return _exception("VirusTotal", e)


# ── AbuseIPDB ─────────────────────────────────────────────────────────────────

def check_ip_abuseipdb(ip: str) -> dict:
    """Check an IP's abuse confidence score."""
    if not API_KEYS["abuseipdb"]:
        return _no_key("AbuseIPDB")
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": API_KEYS["abuseipdb"], "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            timeout=TIMEOUT,
        )
        if resp.status_code != 200:
            return _error("AbuseIPDB", resp.status_code)

        data = resp.json().get("data", {})
        score = data.get("abuseConfidenceScore", 0)

        return {
            "source":          "AbuseIPDB",
            "abuse_score":     score,
            "country":         data.get("countryCode", ""),
            "isp":             data.get("isp", ""),
            "total_reports":   data.get("totalReports", 0),
            "last_reported":   data.get("lastReportedAt", ""),
            "is_tor":          data.get("isTor", False),
            "verdict":         "Malicious" if score >= 50 else ("Suspicious" if score >= 20 else "Clean"),
            "link":            f"https://www.abuseipdb.com/check/{ip}",
        }
    except Exception as e:
        return _exception("AbuseIPDB", e)


# ── URLScan.io ────────────────────────────────────────────────────────────────

def check_url_urlscan(url: str) -> dict:
    """Submit a URL to URLScan.io and retrieve results."""
    if not API_KEYS["urlscan"]:
        return _no_key("URLScan.io")
    try:
        # Submit
        submit = requests.post(
            "https://urlscan.io/api/v1/scan/",
            headers={
                "API-Key": API_KEYS["urlscan"],
                "Content-Type": "application/json",
            },
            json={"url": url, "visibility": "private"},
            timeout=TIMEOUT,
        )
        if submit.status_code not in (200, 201):
            return _error("URLScan.io", submit.status_code)

        scan_id = submit.json().get("uuid")
        if not scan_id:
            return _error("URLScan.io", "No scan ID returned")

        # Poll for result (max 30s)
        result_url = f"https://urlscan.io/api/v1/result/{scan_id}/"
        for _ in range(6):
            time.sleep(5)
            r = requests.get(result_url, timeout=TIMEOUT)
            if r.status_code == 200:
                data = r.json()
                verdicts = data.get("verdicts", {}).get("overall", {})
                return {
                    "source":      "URLScan.io",
                    "malicious":   verdicts.get("malicious", False),
                    "score":       verdicts.get("score", 0),
                    "categories":  verdicts.get("categories", []),
                    "screenshot":  data.get("task", {}).get("screenshotURL", ""),
                    "verdict":     "Malicious" if verdicts.get("malicious") else "Clean",
                    "link":        f"https://urlscan.io/result/{scan_id}/",
                }

        return {"source": "URLScan.io", "verdict": "Timeout — check manually", "link": f"https://urlscan.io/result/{scan_id}/"}

    except Exception as e:
        return _exception("URLScan.io", e)


# ── Bulk enrichment helpers ────────────────────────────────────────────────────

def enrich_iocs(parsed_email: dict) -> dict:
    """
    Run all IOCs through threat intel APIs.
    Returns enriched results dict.
    """
    enriched = {
        "urls":        [],
        "ips":         [],
        "attachments": [],
    }

    for url_obj in parsed_email.get("urls", []):
        url = url_obj["url"]
        vt  = check_url_virustotal(url)
        us  = check_url_urlscan(url)
        enriched["urls"].append({
            "url":       url,
            "domain":    url_obj["domain"],
            "virustotal": vt,
            "urlscan":   us,
            "verdict":   _combined_verdict([vt, us]),
        })

    for ip in parsed_email.get("ips", []):
        vt_ip  = check_ip_virustotal(ip)
        ab_ip  = check_ip_abuseipdb(ip)
        enriched["ips"].append({
            "ip":        ip,
            "virustotal": vt_ip,
            "abuseipdb": ab_ip,
            "verdict":   _combined_verdict([vt_ip, ab_ip]),
        })

    for att in parsed_email.get("attachments", []):
        vt_hash = check_hash_virustotal(att["sha256"])
        enriched["attachments"].append({
            **att,
            "virustotal": vt_hash,
            "verdict":    vt_hash.get("verdict", "Unknown"),
        })

    return enriched


# ── Internal helpers ───────────────────────────────────────────────────────────

def _vt_verdict(malicious: int, suspicious: int) -> str:
    if malicious >= 5:   return "Malicious"
    if malicious >= 1:   return "Suspicious"
    if suspicious >= 3:  return "Suspicious"
    return "Clean"


def _combined_verdict(results: list) -> str:
    verdicts = [r.get("verdict", "Unknown") for r in results]
    if "Malicious" in verdicts:  return "Malicious"
    if "Suspicious" in verdicts: return "Suspicious"
    if all(v == "Clean" for v in verdicts): return "Clean"
    return "Unknown"


def _no_key(source):
    return {"source": source, "verdict": "Skipped — no API key", "error": True}

def _error(source, code):
    return {"source": source, "verdict": f"API error ({code})", "error": True}

def _exception(source, e):
    return {"source": source, "verdict": f"Exception: {str(e)}", "error": True}
