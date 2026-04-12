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

from core.email_parser     import parse_eml
from core.threat_intel     import enrich_iocs
from core.scorer           import compute_score
from core.report_generator import generate_report
from core.case_log         import save_case, get_all_cases, get_stats, update_notes, delete_case
from config                import ANALYST_NAME, REPORT_OUTPUT_DIR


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
  .severity-critical { background:#e74c3c; color:white; padding:4px 12px; border-radius:6px; font-weight:700; font-size:13px; }
  .severity-high     { background:#e67e22; color:white; padding:4px 12px; border-radius:6px; font-weight:700; font-size:13px; }
  .severity-medium   { background:#f1c40f; color:#333;  padding:4px 12px; border-radius:6px; font-weight:700; font-size:13px; }
  .severity-low      { background:#2ecc71; color:white; padding:4px 12px; border-radius:6px; font-weight:700; font-size:13px; }
  .verdict-malicious  { background:#e74c3c; color:white; padding:2px 8px; border-radius:4px; font-size:12px; }
  .verdict-suspicious { background:#e67e22; color:white; padding:2px 8px; border-radius:4px; font-size:12px; }
  .verdict-clean      { background:#2ecc71; color:white; padding:2px 8px; border-radius:4px; font-size:12px; }
  .verdict-unknown    { background:#95a5a6; color:white; padding:2px 8px; border-radius:4px; font-size:12px; }
  .mitre-tag { background:#2c3e50; color:#3498db; padding:3px 8px; border-radius:4px; font-size:12px; font-family:monospace; }
  .case-card { border:1px solid #333; border-radius:8px; padding:12px; margin:6px 0; }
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
    stats = get_stats()
    st.markdown("### Case Log Stats")
    st.metric("Total cases triaged", stats["total"])
    st.metric("Average risk score",  f"{stats['avg_score']}/100")
    by_sev = stats.get("by_severity", {})
    if by_sev:
        st.caption(
            "  ".join([f"{s}: {c}" for s, c in by_sev.items()])
        )

import config
if vt_key:      config.API_KEYS["virustotal"] = vt_key
if abuse_key:   config.API_KEYS["abuseipdb"]  = abuse_key
if urlscan_key: config.API_KEYS["urlscan"]    = urlscan_key

# ── Main navigation ───────────────────────────────────────────────────────────
st.title("🎣 Phishing Email Triage Tool")

main_tab, history_tab = st.tabs(["🔍 New Triage", "🗂️ Case History"])


# ════════════════════════════════════════════════════════════════════════════
# TAB 1 — NEW TRIAGE
# ════════════════════════════════════════════════════════════════════════════
with main_tab:
    st.caption("Upload a .eml file to analyse headers, extract IOCs, query threat intel APIs, and generate a PDF report.")

    uploaded = st.file_uploader(
        "Upload phishing email (.eml)", type=["eml"],
        help="Export from Outlook/Thunderbird/Gmail as .eml"
    )

    # Analyst notes
    analyst_notes = st.text_area(
        "Analyst notes (optional)",
        placeholder="Add your observations, context, or initial hypothesis before running analysis...",
        height=80,
    )

    if not uploaded:
        st.info("👆 Upload a .eml file to get started. Sample phishing emails available at phishtank.com")
        st.markdown("---")
        st.markdown("### What this tool does")
        cols = st.columns(4)
        steps = [
            ("📧", "Parse .eml",  "Extracts headers, body, URLs, IPs, attachments"),
            ("🌐", "Query APIs",  "VirusTotal · AbuseIPDB · URLScan.io"),
            ("📊", "Risk score",  "Weighted signals → Low / Medium / High / Critical"),
            ("📄", "PDF report",  "Professional incident report with MITRE mapping"),
        ]
        for col, (icon, title, desc) in zip(cols, steps):
            with col:
                st.markdown(f"### {icon}")
                st.markdown(f"**{title}**")
                st.caption(desc)
        st.stop()

    # ── Run analysis ──────────────────────────────────────────────────────────
    if st.button("🔍 Run Triage Analysis", type="primary", use_container_width=True):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".eml") as tmp:
            tmp.write(uploaded.read())
            tmp_path = tmp.name

        progress = st.progress(0, "Parsing email...")
        status   = st.empty()

        try:
            status.info("📧 Parsing email headers and body...")
            parsed = parse_eml(tmp_path)
            progress.progress(20, "Email parsed")

            status.info("🌐 Querying threat intel APIs (this may take 15-30s)...")
            enriched = enrich_iocs(parsed)
            progress.progress(65, "Threat intel complete")

            status.info("📊 Computing risk score...")
            scored = compute_score(parsed, enriched)
            progress.progress(80, "Score computed")

            status.info("📄 Generating PDF report...")
            case_id = f"PHI-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
            report_path = generate_report(
                parsed, enriched, scored,
                analyst_name=analyst_name,
                output_dir=REPORT_OUTPUT_DIR,
            )
            progress.progress(92, "Report generated")

            status.info("💾 Saving to case log...")
            save_case(
                case_id=case_id,
                parsed=parsed,
                enriched=enriched,
                scored=scored,
                analyst=analyst_name,
                report_path=report_path,
                notes=analyst_notes,
            )
            progress.progress(100, "Complete")
            status.success(f"✅ Analysis complete! Case ID: **{case_id}**")

            st.session_state["parsed"]       = parsed
            st.session_state["enriched"]     = enriched
            st.session_state["scored"]       = scored
            st.session_state["report"]       = report_path
            st.session_state["case_id"]      = case_id
            st.session_state["analyst_notes"]= analyst_notes

        except Exception as e:
            status.error(f"❌ Error during analysis: {e}")
            st.exception(e)
        finally:
            os.unlink(tmp_path)

    # ── Display results ───────────────────────────────────────────────────────
    if "scored" in st.session_state:
        parsed   = st.session_state["parsed"]
        enriched = st.session_state["enriched"]
        scored   = st.session_state["scored"]
        report   = st.session_state["report"]
        case_id  = st.session_state.get("case_id", "")
        notes    = st.session_state.get("analyst_notes", "")

        severity = scored["severity"]
        score    = scored["score"]

        st.markdown("---")
        st.caption(f"Case ID: `{case_id}`")

        # Metrics banner
        col1, col2, col3, col4, col5 = st.columns(5)
        with col1:
            st.metric("Risk Score", f"{score}/100")
        with col2:
            sev_class = f"severity-{severity.lower()}"
            st.markdown(f'<span class="{sev_class}">{severity}</span>', unsafe_allow_html=True)
            st.caption("Severity")
        with col3:
            st.metric("URLs", scored["total_urls"])
        with col4:
            st.metric("IPs",  scored["total_ips"])
        with col5:
            st.metric("Attachments", scored["total_attachments"])

        st.progress(score / 100)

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
                        st.markdown(f'<span class="{cls}">{verdict}</span> &nbsp; Domain: `{u["domain"]}`', unsafe_allow_html=True)
                        c1, c2 = st.columns(2)
                        with c1:
                            vt = u.get("virustotal",{})
                            st.markdown(f"**VirusTotal:** {vt.get('ratio','--')} detections")
                            if vt.get("link"): st.markdown(f"[View on VT]({vt['link']})")
                        with c2:
                            us = u.get("urlscan",{})
                            st.markdown(f"**URLScan:** {us.get('verdict','--')}")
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

        # Tab 5 — Report + notes
        with tab5:
            st.subheader("Analyst Notes")
            updated_notes = st.text_area("Edit notes", value=notes, height=100, key="notes_edit")
            if st.button("💾 Save notes"):
                update_notes(case_id, updated_notes)
                st.success("Notes saved to case log.")

            st.markdown("---")
            st.subheader("Download PDF Report")
            if Path(report).exists():
                with open(report, "rb") as f:
                    st.download_button(
                        label="📥 Download Triage Report (PDF)",
                        data=f,
                        file_name=Path(report).name,
                        mime="application/pdf",
                        use_container_width=True,
                    )
            st.caption(f"Saved to: `{report}`")

            st.markdown("---")
            st.subheader("Export JSON")
            export = {
                "case_id":  case_id,
                "parsed":   {k: v for k, v in parsed.items() if k != "raw_headers"},
                "enriched": enriched,
                "scored":   scored,
                "notes":    notes,
            }
            st.download_button(
                label="📥 Download JSON",
                data=json.dumps(export, indent=2, default=str),
                file_name=f"{case_id}.json",
                mime="application/json",
                use_container_width=True,
            )


# ════════════════════════════════════════════════════════════════════════════
# TAB 2 — CASE HISTORY
# ════════════════════════════════════════════════════════════════════════════
with history_tab:
    st.subheader("🗂️ Case History")

    cases = get_all_cases()

    if not cases:
        st.info("No cases yet. Run your first triage to see history here.")
        st.stop()

    # Summary metrics
    stats = get_stats()
    m1, m2, m3, m4 = st.columns(4)
    with m1: st.metric("Total Cases",    stats["total"])
    with m2: st.metric("Avg Risk Score", f"{stats['avg_score']}/100")
    with m3: st.metric("Critical",       stats["by_severity"].get("Critical", 0))
    with m4: st.metric("High",           stats["by_severity"].get("High", 0))

    st.markdown("---")

    # Filter bar
    col_f1, col_f2, col_f3 = st.columns([2, 2, 1])
    with col_f1:
        search = st.text_input("Search by subject or sender", placeholder="paypal, gmail.com...")
    with col_f2:
        sev_filter = st.selectbox("Filter by severity", ["All", "Critical", "High", "Medium", "Low"])
    with col_f3:
        st.markdown("<br>", unsafe_allow_html=True)
        if st.button("🔄 Refresh"):
            st.rerun()

    # Apply filters
    filtered = cases
    if search:
        filtered = [c for c in filtered if
                    search.lower() in (c.get("subject","") or "").lower() or
                    search.lower() in (c.get("sender","")  or "").lower()]
    if sev_filter != "All":
        filtered = [c for c in filtered if c["severity"] == sev_filter]

    st.caption(f"Showing {len(filtered)} of {len(cases)} cases")
    st.markdown("---")

    # Case rows
    for case in filtered:
        sev   = case["severity"]
        score = case["score"]
        sev_class = f"severity-{sev.lower()}"

        with st.expander(
            f"[{case['case_id']}]  {case.get('subject','(no subject)')[:60]}  —  {case['analysed_at']}"
        ):
            c1, c2, c3 = st.columns([2, 2, 1])

            with c1:
                st.markdown(f"**Case ID:** `{case['case_id']}`")
                st.markdown(f"**Analyst:** {case['analyst']}")
                st.markdown(f"**Date:** {case['analysed_at']}")
                st.markdown(f"**Sender:** {case.get('sender','')}")
                st.markdown(f"**Subject:** {case.get('subject','')}")

            with c2:
                st.markdown(
                    f"**Severity:** <span class='{sev_class}'>{sev}</span>  &nbsp; **Score:** {score}/100",
                    unsafe_allow_html=True
                )
                st.markdown(f"**SPF:** `{case.get('spf','none')}`  |  **DKIM:** `{case.get('dkim','none')}`  |  **DMARC:** `{case.get('dmarc','none')}`")
                st.markdown(f"**URLs:** {case['total_urls']}  |  **IPs:** {case['total_ips']}  |  **Attachments:** {case['total_attachments']}")
                st.markdown(f"**Malicious URLs:** {case['malicious_urls']}  |  **Malicious IPs:** {case['malicious_ips']}")

                # MITRE tags
                mitre = json.loads(case.get("mitre_techniques") or "[]")
                if mitre:
                    tags = " ".join([f'<span class="mitre-tag">{t["id"]}</span>' for t in mitre])
                    st.markdown(tags, unsafe_allow_html=True)

            with c3:
                # Download PDF if it exists
                report_path = case.get("report_path","")
                if report_path and Path(report_path).exists():
                    with open(report_path, "rb") as f:
                        st.download_button(
                            label="📥 PDF",
                            data=f,
                            file_name=Path(report_path).name,
                            mime="application/pdf",
                            key=f"dl_{case['case_id']}",
                        )
                else:
                    st.caption("PDF not found")

                if st.button("🗑️ Delete", key=f"del_{case['case_id']}"):
                    delete_case(case["case_id"])
                    st.rerun()

            # Analyst notes
            if case.get("notes"):
                st.markdown(f"**Notes:** {case['notes']}")

            # Signals
            signals = json.loads(case.get("signals") or "[]")
            if signals:
                st.markdown("**Triggered signals:**")
                for sig in signals:
                    st.markdown(
                        f"`+{sig['weight']}` **{sig['signal'].replace('_',' ').title()}** — {sig.get('detail','')}"
                    )