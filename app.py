"""
app.py
Streamlit UI for the Phishing Triage Tool.
Run with: streamlit run app.py
"""

import sys
import os
import json
import tempfile
import streamlit as st
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent))

from core.email_parser    import parse_eml
from core.threat_intel    import enrich_iocs
from core.scorer          import compute_score
from core.report_generator import generate_report
from config               import ANALYST_NAME, REPORT_OUTPUT_DIR


# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Phishing Triage Tool",
    page_icon="🎣",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
  .severity-critical { background:#e74c3c; color:white; padding:6px 14px; border-radius:6px; font-weight:700; }
  .severity-high     { background:#e67e22; color:white; padding:6px 14px; border-radius:6px; font-weight:700; }
  .severity-medium   { background:#f1c40f; color:#333;  padding:6px 14px; border-radius:6px; font-weight:700; }
  .severity-low      { background:#2ecc71; color:white; padding:6px 14px; border-radius:6px; font-weight:700; }
  .verdict-malicious  { background:#e74c3c; color:white; padding:2px 8px; border-radius:4px; font-size:12px; }
  .verdict-suspicious { background:#e67e22; color:white; padding:2px 8px; border-radius:4px; font-size:12px; }
  .verdict-clean      { background:#2ecc71; color:white; padding:2px 8px; border-radius:4px; font-size:12px; }
  .verdict-unknown    { background:#95a5a6; color:white; padding:2px 8px; border-radius:4px; font-size:12px; }
  .ioc-box { background:#1a1a2e; color:#e0e0e0; font-family:monospace; font-size:13px; padding:10px; border-radius:6px; }
  .mitre-tag { background:#2c3e50; color:#3498db; padding:3px 8px; border-radius:4px; font-size:12px; font-family:monospace; }
  .signal-row { padding: 4px 0; border-bottom: 1px solid #eee; }
  .stProgress > div > div { background: linear-gradient(90deg, #e74c3c, #e67e22); }
</style>
""", unsafe_allow_html=True)


# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🎣 Phishing Triage Tool")
    st.markdown("---")
    st.markdown("### Analyst")
    analyst_name = st.text_input("Your name", value=ANALYST_NAME)

    st.markdown("### API Keys")
    st.caption("Leave blank to skip that source")
    vt_key      = st.text_input("VirusTotal API key",  type="password")
    abuse_key   = st.text_input("AbuseIPDB API key",   type="password")
    urlscan_key = st.text_input("URLScan.io API key",  type="password")

    st.markdown("---")
    st.markdown("### About")
    st.caption(
        "SOC portfolio project by " + analyst_name + ".\n\n"
        "Analyses phishing emails against VirusTotal, AbuseIPDB, "
        "and URLScan.io and generates a structured PDF triage report."
    )

# Inject sidebar keys into config at runtime
import config
if vt_key:      config.API_KEYS["virustotal"] = vt_key
if abuse_key:   config.API_KEYS["abuseipdb"]  = abuse_key
if urlscan_key: config.API_KEYS["urlscan"]    = urlscan_key

# ── Main area ─────────────────────────────────────────────────────────────────
st.title("🎣 Phishing Email Triage Tool")
st.caption("Upload a .eml file to analyse headers, extract IOCs, query threat intel APIs, and generate a PDF report.")

uploaded = st.file_uploader(
    "Upload phishing email (.eml)", type=["eml"], help="Export from Outlook/Thunderbird/Gmail as .eml"
)

if not uploaded:
    st.info("👆 Upload a .eml file to get started. Sample phishing emails available at phishtank.com")
    st.stop()

# ── Run analysis ──────────────────────────────────────────────────────────────
if st.button("🔍 Run Triage Analysis", type="primary", use_container_width=True):
    with tempfile.NamedTemporaryFile(delete=False, suffix=".eml") as tmp:
        tmp.write(uploaded.read())
        tmp_path = tmp.name

    progress = st.progress(0, "Parsing email...")
    status   = st.empty()

    try:
        # Step 1 — Parse
        status.info("📧 Parsing email headers and body...")
        parsed = parse_eml(tmp_path)
        progress.progress(25, "Email parsed")

        # Step 2 — Threat intel
        status.info("🌐 Querying threat intel APIs (this may take 15-30s)...")
        enriched = enrich_iocs(parsed)
        progress.progress(70, "Threat intel complete")

        # Step 3 — Score
        status.info("📊 Computing risk score...")
        scored = compute_score(parsed, enriched)
        progress.progress(85, "Score computed")

        # Step 4 — Report
        status.info("📄 Generating PDF report...")
        report_path = generate_report(
            parsed, enriched, scored,
            analyst_name=analyst_name,
            output_dir=REPORT_OUTPUT_DIR,
        )
        progress.progress(100, "Complete")
        status.success("✅ Analysis complete!")

        # Store in session state for display
        st.session_state["parsed"]   = parsed
        st.session_state["enriched"] = enriched
        st.session_state["scored"]   = scored
        st.session_state["report"]   = report_path

    except Exception as e:
        status.error(f"❌ Error during analysis: {e}")
        st.exception(e)
    finally:
        os.unlink(tmp_path)

# ── Display results ───────────────────────────────────────────────────────────
if "scored" in st.session_state:
    parsed   = st.session_state["parsed"]
    enriched = st.session_state["enriched"]
    scored   = st.session_state["scored"]
    report   = st.session_state["report"]

    severity = scored["severity"]
    score    = scored["score"]

    st.markdown("---")

    # Score banner
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Risk Score", f"{score}/100")
    with col2:
        sev_class = f"severity-{severity.lower()}"
        st.markdown(f'<span class="{sev_class}">{severity}</span>', unsafe_allow_html=True)
        st.caption("Severity")
    with col3:
        st.metric("URLs found",       scored["total_urls"])
    with col4:
        st.metric("Attachments",      scored["total_attachments"])

    st.progress(score / 100)

    # ── Tabs ──────────────────────────────────────────────────────────────────
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "📧 Email Details", "🔗 IOC Analysis", "⚡ Risk Signals", "🗺️ MITRE ATT&CK", "📥 Report"
    ])

    # Tab 1 — Email details
    with tab1:
        st.subheader("Email Metadata")
        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown(f"**Subject:** {parsed.get('subject','')}")
            st.markdown(f"**From:** {parsed.get('sender','')}")
            st.markdown(f"**Reply-To:** {parsed.get('reply_to','') or 'Not set'}")
            st.markdown(f"**Date:** {parsed.get('date','')}")
        with col_b:
            st.markdown(f"**SPF:** `{parsed.get('spf','none')}`")
            st.markdown(f"**DKIM:** `{parsed.get('dkim','none')}`")
            st.markdown(f"**DMARC:** `{parsed.get('dmarc','none')}`")
            mismatch = "⚠️ YES" if parsed.get("domain_mismatch") else "✅ No"
            st.markdown(f"**Domain mismatch:** {mismatch}")

        with st.expander("Raw headers"):
            st.code(parsed.get("raw_headers",""), language="text")

        if parsed.get("body_text"):
            with st.expander("Plain text body"):
                st.text(parsed["body_text"][:3000])

    # Tab 2 — IOCs
    with tab2:
        st.subheader("URLs")
        if enriched.get("urls"):
            for u in enriched["urls"]:
                verdict = u.get("verdict","Unknown")
                cls = f"verdict-{verdict.lower()}"
                with st.expander(f"{u['url'][:80]}"):
                    st.markdown(
                        f'<span class="{cls}">{verdict}</span> &nbsp; Domain: `{u["domain"]}`',
                        unsafe_allow_html=True
                    )
                    c1, c2 = st.columns(2)
                    with c1:
                        vt = u.get("virustotal",{})
                        st.markdown(f"**VirusTotal:** {vt.get('ratio','—')} detections")
                        if vt.get("link"): st.markdown(f"[View on VT]({vt['link']})")
                    with c2:
                        us = u.get("urlscan",{})
                        st.markdown(f"**URLScan:** {us.get('verdict','—')}")
                        if us.get("link"): st.markdown(f"[View scan]({us['link']})")
        else:
            st.info("No URLs extracted.")

        st.subheader("IPs")
        if enriched.get("ips"):
            for ip_obj in enriched["ips"]:
                verdict = ip_obj.get("verdict","Unknown")
                cls = f"verdict-{verdict.lower()}"
                with st.expander(f"{ip_obj['ip']}"):
                    st.markdown(f'<span class="{cls}">{verdict}</span>', unsafe_allow_html=True)
                    ab = ip_obj.get("abuseipdb",{})
                    if not ab.get("error"):
                        st.markdown(f"**Abuse score:** {ab.get('abuse_score',0)}%  |  **Country:** {ab.get('country','')}  |  **ISP:** {ab.get('isp','')}")
                        st.markdown(f"**Reports:** {ab.get('total_reports',0)}  |  **Tor exit:** {'Yes' if ab.get('is_tor') else 'No'}")
        else:
            st.info("No external IPs extracted.")

        st.subheader("Attachments")
        if enriched.get("attachments"):
            for att in enriched["attachments"]:
                verdict = att.get("verdict","Unknown")
                cls = f"verdict-{verdict.lower()}"
                with st.expander(f"{att['filename']}"):
                    st.markdown(f'<span class="{cls}">{verdict}</span>', unsafe_allow_html=True)
                    st.markdown(f"**Size:** {att['size_bytes']} bytes")
                    st.code(f"MD5:    {att['md5']}\nSHA256: {att['sha256']}", language="text")
        else:
            st.info("No attachments found.")

    # Tab 3 — Risk signals
    with tab3:
        st.subheader("Triggered Signals")
        if scored.get("signals"):
            for sig in scored["signals"]:
                col_s, col_d, col_w = st.columns([3, 5, 1])
                with col_s:
                    st.markdown(f"**{sig['signal'].replace('_',' ').title()}**")
                with col_d:
                    st.caption(sig.get("detail",""))
                with col_w:
                    st.markdown(f"`+{sig['weight']}`")
                st.divider()
        else:
            st.success("No risk signals triggered.")

    # Tab 4 — MITRE
    with tab4:
        st.subheader("MITRE ATT&CK Techniques")
        if scored.get("mitre_techniques"):
            for t in scored["mitre_techniques"]:
                st.markdown(
                    f'<span class="mitre-tag">{t["id"]}</span> &nbsp; **{t["name"]}** &nbsp; '
                    f'[View on ATT&CK](https://attack.mitre.org/techniques/{t["id"].replace(".","/")})',
                    unsafe_allow_html=True
                )
                st.markdown("")
        else:
            st.info("No MITRE techniques mapped.")

    # Tab 5 — Download report
    with tab5:
        st.subheader("Download PDF Report")
        with open(report, "rb") as f:
            st.download_button(
                label="📥 Download Triage Report (PDF)",
                data=f,
                file_name=Path(report).name,
                mime="application/pdf",
                use_container_width=True,
            )
        st.caption(f"Saved locally to: `{report}`")

        st.markdown("---")
        st.subheader("Export raw JSON")
        export = {
            "parsed":   {k: v for k, v in parsed.items() if k != "raw_headers"},
            "enriched": enriched,
            "scored":   scored,
        }
        st.download_button(
            label="📥 Download JSON",
            data=json.dumps(export, indent=2, default=str),
            file_name=f"triage_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            mime="application/json",
            use_container_width=True,
        )


# ── Demo card shown before upload ─────────────────────────────────────────────
def _show_demo_card():
    st.markdown("---")
    st.markdown("### What this tool does")
    cols = st.columns(4)
    steps = [
        ("📧", "Parse .eml", "Extracts headers, body, URLs, IPs, attachments"),
        ("🌐", "Query APIs", "VirusTotal · AbuseIPDB · URLScan.io"),
        ("📊", "Risk score", "Weighted signals → Low / Medium / High / Critical"),
        ("📄", "PDF report", "Professional incident report, ready to show recruiters"),
    ]
    for col, (icon, title, desc) in zip(cols, steps):
        with col:
            st.markdown(f"### {icon}")
            st.markdown(f"**{title}**")
            st.caption(desc)
