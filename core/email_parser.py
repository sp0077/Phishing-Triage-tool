"""
email_parser.py
Extracts headers, URLs, IPs, attachments, and metadata from .eml files.
"""

import email
import re
import hashlib
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse
from pathlib import Path


# ── Regex patterns ─────────────────────────────────────────────────────────────
URL_REGEX = re.compile(
    r'https?://[^\s<>"\')\]]+', re.IGNORECASE
)
IP_REGEX = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
PRIVATE_IP_REGEX = re.compile(
    r'^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|::1)'
)


def parse_eml(file_path: str) -> dict:
    """
    Parse a .eml file and return structured data.

    Returns:
        dict with keys: headers, body_text, body_html, urls, ips,
                        attachments, sender_domain, reply_to, raw_headers
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    result = {
        "subject":        msg.get("Subject", ""),
        "sender":         msg.get("From", ""),
        "sender_domain":  _extract_domain(msg.get("From", "")),
        "reply_to":       msg.get("Reply-To", ""),
        "date":           msg.get("Date", ""),
        "to":             msg.get("To", ""),
        "return_path":    msg.get("Return-Path", ""),
        "message_id":     msg.get("Message-ID", ""),
        "x_mailer":       msg.get("X-Mailer", ""),
        "x_originating_ip": msg.get("X-Originating-IP", ""),
        "spf":            _extract_auth_result(msg, "spf"),
        "dkim":           _extract_auth_result(msg, "dkim"),
        "dmarc":          _extract_auth_result(msg, "dmarc"),
        "raw_headers":    _get_raw_headers(msg),
        "body_text":      "",
        "body_html":      "",
        "urls":           [],
        "ips":            [],
        "attachments":    [],
    }

    # Walk all MIME parts
    for part in msg.walk():
        ctype = part.get_content_type()
        disposition = str(part.get("Content-Disposition", ""))

        if "attachment" in disposition:
            filename = part.get_filename() or "unknown"
            payload = part.get_payload(decode=True) or b""
            result["attachments"].append({
                "filename": filename,
                "content_type": ctype,
                "size_bytes": len(payload),
                "md5":  hashlib.md5(payload).hexdigest(),
                "sha256": hashlib.sha256(payload).hexdigest(),
            })

        elif ctype == "text/plain":
            result["body_text"] += _decode_part(part)

        elif ctype == "text/html":
            result["body_html"] += _decode_part(part)

    # Extract IOCs from body
    combined_body = result["body_text"] + result["body_html"]
    result["urls"] = _extract_urls(combined_body)
    result["ips"]  = _extract_ips(combined_body, result["raw_headers"])

    # Flag domain mismatch (From vs Reply-To)
    reply_domain = _extract_domain(result["reply_to"])
    result["domain_mismatch"] = (
        bool(reply_domain)
        and bool(result["sender_domain"])
        and reply_domain != result["sender_domain"]
    )

    return result


# ── Helpers ────────────────────────────────────────────────────────────────────

def _decode_part(part) -> str:
    payload = part.get_payload(decode=True)
    if not payload:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except Exception:
        return payload.decode("utf-8", errors="replace")


def _extract_domain(address: str) -> str:
    match = re.search(r'@([\w.\-]+)', address)
    return match.group(1).lower() if match else ""


def _extract_urls(text: str) -> list:
    raw = URL_REGEX.findall(text)
    seen, result = set(), []
    for url in raw:
        url = url.rstrip(".,;)>\"'")
        if url not in seen:
            seen.add(url)
            parsed = urlparse(url)
            result.append({
                "url":    url,
                "domain": parsed.netloc,
                "scheme": parsed.scheme,
            })
    return result


def _extract_ips(text: str, headers: str) -> list:
    combined = text + headers
    raw = IP_REGEX.findall(combined)
    seen, result = set(), []
    for ip in raw:
        if ip not in seen and not PRIVATE_IP_REGEX.match(ip):
            seen.add(ip)
            result.append(ip)
    return result


def _extract_auth_result(msg, key: str) -> str:
    auth_header = msg.get("Authentication-Results", "")
    pattern = rf'{key}=(\S+)'
    match = re.search(pattern, auth_header, re.IGNORECASE)
    return match.group(1).rstrip(";") if match else "none"


def _get_raw_headers(msg) -> str:
    lines = []
    for key, val in msg.items():
        lines.append(f"{key}: {val}")
    return "\n".join(lines)
