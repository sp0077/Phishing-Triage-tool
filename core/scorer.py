"""
scorer.py
Computes a risk score (0-100) and severity label from parsed email + enriched IOCs.
Each signal contributes weighted points. Final score → Low / Medium / High / Critical.
"""


# ── Weight table ───────────────────────────────────────────────────────────────
WEIGHTS = {
    # Authentication failures
    "spf_fail":             15,
    "dkim_fail":            15,
    "dmarc_fail":           10,

    # Header anomalies
    "domain_mismatch":      20,   # From ≠ Reply-To domain
    "no_reply_to":           0,
    "x_originating_ip":      5,

    # IOC hits
    "malicious_url":        30,
    "suspicious_url":       15,
    "malicious_ip":         25,
    "suspicious_ip":        10,
    "malicious_attachment": 40,
    "suspicious_attachment":20,

    # Content signals
    "urgency_keywords":     10,
    "credential_keywords":  10,
    "link_count_high":       5,   # >5 unique URLs

    # Structural signals
    "html_only":             5,
    "attachment_present":    5,
    "executable_attachment": 20,

    # Add to WEIGHTS dict
    "free_email_sender":    10,   # Gmail/Yahoo sending "official" emails
    "url_shortener":        15,   # bit.ly, tinyurl etc hiding destination
    "mismatched_display":   15,   # display text says "PayPal" but href is different
    "no_message_id":         8,   # missing Message-ID is a spam signal
    "new_tld":              10,   # .xyz .top .click domains are high-risk
}

URGENCY_KEYWORDS = [
    "urgent", "immediately", "account suspended", "verify now",
    "click here", "limited time", "action required", "your account",
    "unusual activity", "confirm your identity", "expire",
]

CREDENTIAL_KEYWORDS = [
    "password", "username", "login", "sign in", "credentials",
    "bank", "paypal", "credit card", "ssn", "social security",
    "otp", "one-time", "authenticate",
]

EXECUTABLE_EXTENSIONS = {
    ".exe", ".bat", ".ps1", ".vbs", ".js", ".jar",
    ".cmd", ".scr", ".msi", ".hta", ".py",
}


def compute_score(parsed: dict, enriched: dict) -> dict:
    """
    Returns:
        {
            score: int (0-100),
            severity: str,
            color: str,
            signals: list of triggered signal dicts,
            mitre_techniques: list
        }
    """
    points = 0
    signals = []

    def add(name: str, detail: str = "", weight: int = 0):
        nonlocal points
        w = weight or WEIGHTS.get(name, 0)
        points += w
        signals.append({"signal": name, "detail": detail, "weight": w})

    # ── Authentication ────────────────────────────────────────────────────────
    if parsed.get("spf") not in ("pass",):
        add("spf_fail", f"SPF={parsed.get('spf')}")
    if parsed.get("dkim")  not in ("pass", "none"):
        add("dkim_fail",  f"DKIM={parsed.get('dkim')}")
    if parsed.get("dmarc") not in ("pass", "none"):
        add("dmarc_fail", f"DMARC={parsed.get('dmarc')}")

    # ── Header anomalies ──────────────────────────────────────────────────────
    if parsed.get("domain_mismatch"):
        add("domain_mismatch",
            f"From={parsed.get('sender_domain')} vs Reply-To={_extract_domain(parsed.get('reply_to',''))}")

    if parsed.get("x_originating_ip"):
        add("x_originating_ip", parsed["x_originating_ip"])

    # ── IOC hits ─────────────────────────────────────────────────────────────
    seen_urls = set()
    for url_obj in enriched.get("urls", []):
        if url_obj["url"] in seen_urls:
            continue
        seen_urls.add(url_obj["url"])
        v = url_obj.get("verdict", "Unknown")
        if v == "Malicious":
            add("malicious_url",  url_obj["url"])
        elif v == "Suspicious":
            add("suspicious_url", url_obj["url"])

    for ip_obj in enriched.get("ips", []):
        v = ip_obj.get("verdict", "Unknown")
        if v == "Malicious":
            add("malicious_ip",  ip_obj["ip"])
        elif v == "Suspicious":
            add("suspicious_ip", ip_obj["ip"])

    for att in enriched.get("attachments", []):
        v = att.get("verdict", "Unknown")
        if v == "Malicious":
            add("malicious_attachment", att["filename"])
        elif v == "Suspicious":
            add("suspicious_attachment", att["filename"])

        ext = "." + att["filename"].rsplit(".", 1)[-1].lower() if "." in att["filename"] else ""
        if ext in EXECUTABLE_EXTENSIONS:
            add("executable_attachment", f"{att['filename']} ({ext})")

    # ── Content signals ───────────────────────────────────────────────────────
    body = (parsed.get("body_text", "") + parsed.get("body_html", "")).lower()

    urgency_hits = [kw for kw in URGENCY_KEYWORDS if kw in body]
    if urgency_hits:
        add("urgency_keywords", ", ".join(urgency_hits[:3]))

    cred_hits = [kw for kw in CREDENTIAL_KEYWORDS if kw in body]
    if cred_hits:
        add("credential_keywords", ", ".join(cred_hits[:3]))

    if len(parsed.get("urls", [])) > 5:
        add("link_count_high", f"{len(parsed['urls'])} URLs found")

    # ── Structural signals ────────────────────────────────────────────────────
    if not parsed.get("body_text") and parsed.get("body_html"):
        add("html_only", "No plain-text version")

    if parsed.get("attachments"):
        add("attachment_present", f"{len(parsed['attachments'])} attachment(s)")

    # ── Clamp to 100 ─────────────────────────────────────────────────────────
    final_score = min(points, 100)

    severity, color = _severity(final_score)

    mitre = _map_mitre(signals)

    # Free email provider posing as business
    FREE_PROVIDERS = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com"]
    sender_domain = parsed.get("sender_domain", "")
    if any(p in sender_domain for p in FREE_PROVIDERS):
        add("free_email_sender", f"Sender uses {sender_domain}")

    # URL shorteners
    SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy"]
    for url_obj in parsed.get("urls", []):
        if any(s in url_obj.get("domain", "") for s in SHORTENERS):
            add("url_shortener", url_obj["domain"])
            break

    # No Message-ID
    if not parsed.get("message_id"):
        add("no_message_id", "Missing Message-ID header")

    # High-risk TLDs
    RISKY_TLDS = [".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf"]
    for url_obj in parsed.get("urls", []):
        domain = url_obj.get("domain", "")
        if any(domain.endswith(t) for t in RISKY_TLDS):
            add("new_tld", f"{domain} uses high-risk TLD")
            break

    return {
        "score":            final_score,
        "severity":         severity,
        "color":            color,
        "signals":          signals,
        "mitre_techniques": mitre,
        "total_urls":       len(parsed.get("urls", [])),
        "total_ips":        len(parsed.get("ips", [])),
        "total_attachments":len(parsed.get("attachments", [])),

    }


# ── Helpers ───────────────────────────────────────────────────────────────────

def _severity(score: int) -> tuple:
    if score >= 75: return ("Critical", "#e74c3c")
    if score >= 50: return ("High",     "#e67e22")
    if score >= 25: return ("Medium",   "#f1c40f")
    return               ("Low",       "#2ecc71")


def _map_mitre(signals: list) -> list:
    mapping = {
        "malicious_url":         ("T1566.002", "Phishing: Spearphishing Link"),
        "suspicious_url":        ("T1566.002", "Phishing: Spearphishing Link"),
        "malicious_attachment":  ("T1566.001", "Phishing: Spearphishing Attachment"),
        "suspicious_attachment": ("T1566.001", "Phishing: Spearphishing Attachment"),
        "executable_attachment": ("T1204.002", "User Execution: Malicious File"),
        "credential_keywords":   ("T1598",     "Phishing for Information"),
        "domain_mismatch":       ("T1036",     "Masquerading"),
        "malicious_ip":          ("T1071",     "Application Layer Protocol"),
    }
    seen, result = set(), []
    for sig in signals:
        name = sig["signal"]
        if name in mapping and name not in seen:
            seen.add(name)
            tid, tname = mapping[name]
            result.append({"id": tid, "name": tname})
    return result


def _extract_domain(address: str) -> str:
    import re
    match = re.search(r'@([\w.\-]+)', address)
    return match.group(1).lower() if match else ""
