"""
case_log.py
SQLite-backed case history for the Phishing Triage Tool.
Every completed triage is saved as a case record.
"""

import sqlite3
import json
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).parent.parent / "data" / "cases.db"


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create tables if they don't exist."""
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id       TEXT    NOT NULL UNIQUE,
                analysed_at   TEXT    NOT NULL,
                analyst       TEXT    NOT NULL,
                subject       TEXT,
                sender        TEXT,
                sender_domain TEXT,
                score         INTEGER NOT NULL,
                severity      TEXT    NOT NULL,
                spf           TEXT,
                dkim          TEXT,
                dmarc         TEXT,
                domain_mismatch INTEGER,
                total_urls    INTEGER DEFAULT 0,
                total_ips     INTEGER DEFAULT 0,
                total_attachments INTEGER DEFAULT 0,
                malicious_urls    INTEGER DEFAULT 0,
                malicious_ips     INTEGER DEFAULT 0,
                mitre_techniques  TEXT,
                signals           TEXT,
                report_path       TEXT,
                notes             TEXT
            )
        """)
        conn.commit()


def save_case(case_id: str, parsed: dict, enriched: dict,
              scored: dict, analyst: str,
              report_path: str, notes: str = "") -> int:
    """
    Save a triage result to the database.
    Returns the row ID.
    """
    init_db()

    # Count malicious hits
    malicious_urls = sum(1 for u in enriched.get("urls", []) if u.get("verdict") == "Malicious")
    malicious_ips  = sum(1 for i in enriched.get("ips",  []) if i.get("verdict") == "Malicious")

    mitre_json   = json.dumps(scored.get("mitre_techniques", []))
    signals_json = json.dumps(scored.get("signals", []))

    with _connect() as conn:
        cursor = conn.execute("""
            INSERT OR REPLACE INTO cases (
                case_id, analysed_at, analyst,
                subject, sender, sender_domain,
                score, severity,
                spf, dkim, dmarc, domain_mismatch,
                total_urls, total_ips, total_attachments,
                malicious_urls, malicious_ips,
                mitre_techniques, signals,
                report_path, notes
            ) VALUES (
                ?, ?, ?,
                ?, ?, ?,
                ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?,
                ?, ?,
                ?, ?
            )
        """, (
            case_id,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            analyst,
            parsed.get("subject", ""),
            parsed.get("sender",  ""),
            parsed.get("sender_domain", ""),
            scored.get("score", 0),
            scored.get("severity", "Low"),
            parsed.get("spf",  "none"),
            parsed.get("dkim", "none"),
            parsed.get("dmarc","none"),
            1 if parsed.get("domain_mismatch") else 0,
            scored.get("total_urls", 0),
            scored.get("total_ips",  0),
            scored.get("total_attachments", 0),
            malicious_urls,
            malicious_ips,
            mitre_json,
            signals_json,
            report_path,
            notes,
        ))
        conn.commit()
        return cursor.lastrowid


def get_all_cases() -> list:
    """Return all cases ordered by most recent first."""
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM cases ORDER BY analysed_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def get_case(case_id: str):
    """Return a single case by case_id."""
    init_db()
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM cases WHERE case_id = ?", (case_id,)
        ).fetchone()
    return dict(row) if row else None


def update_notes(case_id: str, notes: str):
    """Update analyst notes for an existing case."""
    init_db()
    with _connect() as conn:
        conn.execute(
            "UPDATE cases SET notes = ? WHERE case_id = ?",
            (notes, case_id)
        )
        conn.commit()


def delete_case(case_id: str):
    """Delete a case record (not the PDF)."""
    init_db()
    with _connect() as conn:
        conn.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))
        conn.commit()


def get_stats() -> dict:
    """Aggregate stats across all cases — for dashboard summary."""
    init_db()
    with _connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
        by_severity = conn.execute("""
            SELECT severity, COUNT(*) as count
            FROM cases GROUP BY severity
        """).fetchall()
        avg_score = conn.execute(
            "SELECT AVG(score) FROM cases"
        ).fetchone()[0] or 0
        recent = conn.execute("""
            SELECT case_id, severity, score, analysed_at
            FROM cases ORDER BY analysed_at DESC LIMIT 5
        """).fetchall()

    return {
        "total":       total,
        "avg_score":   round(avg_score, 1),
        "by_severity": {r["severity"]: r["count"] for r in by_severity},
        "recent":      [dict(r) for r in recent],
    }