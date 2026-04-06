"""
report_generator.py
Generates a professional SOC incident triage report as PDF.
Uses fpdf2 (pip install fpdf2).
"""

from fpdf import FPDF
from datetime import datetime
from pathlib import Path


SEVERITY_COLORS = {
    "Critical": (231, 76,  60),
    "High":     (230, 126, 34),
    "Medium":   (241, 196, 15),
    "Low":      (46,  204, 113),
}

GRAY       = (100, 100, 100)
DARK       = (30,  30,  30)
LIGHT_GRAY = (245, 245, 245)
WHITE      = (255, 255, 255)
ACCENT     = (41,  128, 185)

PAGE_W = 180
KEY_W  = 50
VAL_W  = 130


def _safe(text) -> str:
    if text is None:
        return "-"
    text = str(text)
    replacements = {
        "\u2026": "...", "\u2014": "--", "\u2013": "-",
        "\u2018": "'",  "\u2019": "'",  "\u201c": '"',
        "\u201d": '"',  "\u2022": "*",  "\u00a0": " ",
        "\u2212": "-",  "\u2011": "-",  "\u2010": "-",
    }
    for char, replacement in replacements.items():
        text = text.replace(char, replacement)
    return text.encode("latin-1", errors="replace").decode("latin-1")


class TriageReport(FPDF):

    def header(self):
        self.set_fill_color(20, 30, 48)
        self.rect(0, 0, 210, 18, "F")
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(*WHITE)
        self.set_xy(10, 4)
        self.cell(0, 10, "PHISHING TRIAGE REPORT  |  SOC ANALYST PORTFOLIO", ln=False)
        self.set_xy(0, 4)
        self.cell(200, 10, "CONFIDENTIAL", align="R")
        self.ln(14)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*GRAY)
        self.cell(0, 10,
                  f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}  |  Page {self.page_no()}",
                  align="C")

    def section_title(self, title: str):
        self.ln(4)
        self.set_fill_color(*ACCENT)
        self.set_text_color(*WHITE)
        self.set_font("Helvetica", "B", 10)
        self.cell(0, 7, _safe(f"  {title.upper()}"), ln=True, fill=True)
        self.set_text_color(*DARK)
        self.ln(2)

    def kv_row(self, key: str, value: str, shade: bool = False):
        if shade:
            self.set_fill_color(*LIGHT_GRAY)
        else:
            self.set_fill_color(*WHITE)
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(*GRAY)
        self.cell(KEY_W, 6, _safe(key), fill=True, ln=False)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*DARK)
        val = _safe(value)
        if len(val) > 85:
            val = val[:82] + "..."
        self.cell(VAL_W, 6, val, fill=True, ln=True)

    def verdict_chip(self, verdict: str):
        colors = {
            "Malicious":  (192, 57,  43),
            "Suspicious": (211, 84,   0),
            "Clean":      (39,  174, 96),
            "Unknown":    (127, 140, 141),
        }
        verdict = _safe(str(verdict)).strip().capitalize()
        c = colors.get(verdict, (127, 140, 141))
        self.set_fill_color(*c)
        self.set_text_color(*WHITE)
        self.set_font("Helvetica", "B", 8)
        self.cell(22, 5, verdict, fill=True, align="C")
        self.set_text_color(*DARK)


def generate_report(parsed: dict, enriched: dict, scored: dict,
                    analyst_name: str = "SOC Analyst",
                    output_dir: str = "reports") -> str:

    pdf = TriageReport(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_margins(15, 22, 15)

    severity = _safe(scored.get("severity", "Low"))
    score    = scored.get("score", 0)
    sev_rgb  = SEVERITY_COLORS.get(severity, (100, 100, 100))
    case_id  = f"PHI-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

    # Title
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(*DARK)
    pdf.cell(0, 10, "Phishing Email Triage Report", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*GRAY)
    pdf.cell(0, 6, _safe(f"Case ID: {case_id}  |  Analyst: {analyst_name}"), ln=True)
    pdf.ln(2)

    # Score banner
    pdf.set_fill_color(*sev_rgb)
    pdf.set_text_color(*WHITE)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 12, _safe(f"  SEVERITY: {severity.upper()}   |   RISK SCORE: {score}/100"),
             ln=True, fill=True)
    pdf.set_text_color(*DARK)
    pdf.ln(3)

    # 1. Email metadata
    pdf.section_title("1. Email Metadata")
    rows = [
        ("Subject",     parsed.get("subject",     "")),
        ("From",        parsed.get("sender",      "")),
        ("Reply-To",    parsed.get("reply_to",    "") or "Not set"),
        ("Date",        parsed.get("date",        "")),
        ("Message-ID",  parsed.get("message_id",  "")),
        ("Return-Path", parsed.get("return_path", "")),
        ("X-Mailer",    parsed.get("x_mailer",    "") or "Not disclosed"),
    ]
    for i, (k, v) in enumerate(rows):
        pdf.kv_row(k, str(v), shade=(i % 2 == 0))
    pdf.ln(2)

    # 2. Authentication
    pdf.section_title("2. Email Authentication")
    auth_rows = [
        ("SPF",             parsed.get("spf",   "none")),
        ("DKIM",            parsed.get("dkim",  "none")),
        ("DMARC",           parsed.get("dmarc", "none")),
        ("Domain mismatch", "YES - From != Reply-To" if parsed.get("domain_mismatch") else "No"),
    ]
    for i, (k, v) in enumerate(auth_rows):
        pdf.kv_row(k, str(v), shade=(i % 2 == 0))
    pdf.ln(2)

    # 3. IOCs
    pdf.section_title("3. Indicators of Compromise (IOCs)")

    if enriched.get("urls"):
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*GRAY)
        pdf.cell(0, 6, _safe(f"URLs found: {len(enriched['urls'])}"), ln=True)
        pdf.set_text_color(*DARK)
        for url_obj in enriched["urls"]:
            pdf.set_x(15)
            pdf.verdict_chip(url_obj.get("verdict", "Unknown"))
            url_display = _safe(url_obj.get("url", ""))
            if len(url_display) > 72:
                url_display = url_display[:69] + "..."
            pdf.set_font("Helvetica", "", 8)
            pdf.cell(0, 5, "  " + url_display, ln=True)
        pdf.ln(2)

    if enriched.get("ips"):
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*GRAY)
        pdf.cell(0, 6, _safe(f"IPs found: {len(enriched['ips'])}"), ln=True)
        pdf.set_text_color(*DARK)
        for ip_obj in enriched["ips"]:
            pdf.set_x(15)
            pdf.verdict_chip(ip_obj.get("verdict", "Unknown"))
            ab      = ip_obj.get("abuseipdb", {})
            country = _safe(ab.get("country", ""))
            isp     = _safe(ab.get("isp", ""))
            ip_str  = _safe(ip_obj.get("ip", ""))
            detail  = f"  {ip_str}  {country} | {isp}"
            if len(detail) > 78:
                detail = detail[:75] + "..."
            pdf.set_font("Helvetica", "", 8)
            pdf.cell(0, 5, detail, ln=True)
        pdf.ln(2)

    if enriched.get("attachments"):
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*GRAY)
        pdf.cell(0, 6, _safe(f"Attachments: {len(enriched['attachments'])}"), ln=True)
        pdf.set_text_color(*DARK)
        for att in enriched["attachments"]:
            pdf.set_x(15)
            pdf.verdict_chip(att.get("verdict", "Unknown"))
            fname = _safe(att.get("filename", "unknown"))
            size  = att.get("size_bytes", 0)
            sha   = _safe(att.get("sha256", ""))[:32]
            pdf.set_font("Helvetica", "", 8)
            pdf.cell(0, 5, _safe(f"  {fname}  ({size} bytes)  SHA256: {sha}..."), ln=True)
        pdf.ln(2)

    if not any([enriched.get("urls"), enriched.get("ips"), enriched.get("attachments")]):
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(*GRAY)
        pdf.cell(0, 6, "No IOCs found.", ln=True)
        pdf.set_text_color(*DARK)
    pdf.ln(2)

    # 4. Risk signals
    pdf.section_title("4. Triggered Risk Signals")
    if scored.get("signals"):
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_fill_color(220, 220, 220)
        pdf.cell(70, 6, "Signal", fill=True)
        pdf.cell(85, 6, "Detail", fill=True)
        pdf.cell(25, 6, "Points", fill=True, ln=True)
        for i, sig in enumerate(scored["signals"]):
            pdf.set_font("Helvetica", "", 9)
            if i % 2 == 0:
                pdf.set_fill_color(*LIGHT_GRAY)
            else:
                pdf.set_fill_color(*WHITE)
            label  = _safe(sig.get("signal", "").replace("_", " ").title())[:38]
            detail = _safe(str(sig.get("detail", "")))[:42]
            pts    = _safe(f"+{sig.get('weight', 0)}")
            pdf.cell(70, 5, label,  fill=True)
            pdf.cell(85, 5, detail, fill=True)
            pdf.cell(25, 5, pts,    fill=True, ln=True)
    else:
        pdf.set_font("Helvetica", "I", 9)
        pdf.cell(0, 6, "No signals triggered.", ln=True)
    pdf.ln(2)

    # 5. MITRE
    pdf.section_title("5. MITRE ATT&CK Techniques")
    if scored.get("mitre_techniques"):
        for t in scored["mitre_techniques"]:
            pdf.set_fill_color(*ACCENT)
            pdf.set_text_color(*WHITE)
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(20, 6, _safe(t.get("id", "")), fill=True)
            pdf.set_fill_color(*LIGHT_GRAY)
            pdf.set_text_color(*DARK)
            pdf.set_font("Helvetica", "", 9)
            pdf.cell(0, 6, _safe("  " + t.get("name", "")), fill=True, ln=True)
        pdf.ln(2)
    else:
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(*GRAY)
        pdf.cell(0, 6, "No MITRE techniques mapped.", ln=True)
        pdf.set_text_color(*DARK)
    pdf.ln(2)

    # 6. Verdict
    pdf.section_title("6. Analyst Verdict & Recommendation")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*DARK)
    for line in _safe(_recommendation(severity)).split("\n"):
        pdf.cell(0, 6, line.strip(), ln=True)
    pdf.ln(4)

    pdf.set_draw_color(*GRAY)
    pdf.line(15, pdf.get_y(), 85, pdf.get_y())
    pdf.ln(2)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(*GRAY)
    pdf.cell(0, 5,
             _safe(f"Analyst: {analyst_name}  |  Date: {datetime.now().strftime('%Y-%m-%d')}"),
             ln=True)

    # Save
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    filename = f"{case_id}.pdf"
    out_path = str(Path(output_dir) / filename)
    pdf.output(out_path)
    return out_path


def _recommendation(severity: str) -> str:
    recs = {
        "Critical": (
            "IMMEDIATE ACTION REQUIRED.\n"
            "1. Block sender domain at mail gateway immediately.\n"
            "2. Quarantine all similar emails from this sender across the organization.\n"
            "3. If recipient interacted with any link or attachment, escalate to IR team.\n"
            "4. Submit all IOCs to threat intel platform and block at perimeter.\n"
            "5. Notify affected users and initiate security awareness follow-up."
        ),
        "High": (
            "HIGH RISK. Strong indicators of phishing present.\n"
            "1. Block sender and associated domains at mail gateway.\n"
            "2. Verify whether recipient clicked any links or opened attachments.\n"
            "3. Submit IOCs to your SIEM for correlation against other alerts.\n"
            "4. Escalate to Tier 2 if endpoint interaction is confirmed."
        ),
        "Medium": (
            "MEDIUM RISK. Some suspicious signals detected but no confirmed malicious IOCs.\n"
            "1. Treat as suspicious and monitor sender domain for further activity.\n"
            "2. Advise recipient not to interact with any links or attachments.\n"
            "3. Log IOCs for future correlation.\n"
            "4. Re-evaluate if additional context becomes available."
        ),
        "Low": (
            "LOW RISK. Minimal indicators present.\n"
            "1. No immediate action required.\n"
            "2. Log for baseline tracking.\n"
            "3. If recipient reports further suspicious activity, re-triage."
        ),
    }
    return recs.get(severity, "Unable to generate recommendation.")
