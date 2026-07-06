"""
virustotal.py — thin wrapper around the VirusTotal v3 API
--------------------------------------------------------------
This is the "real security feature" layer: it doesn't just ask an LLM
whether something looks dangerous, it queries an actual threat-intel
database and returns real detection counts from 70+ antivirus engines.

Two lookup types are supported, both free-tier friendly:
  - File hash (MD5 / SHA1 / SHA256): instant lookup, no waiting.
  - URL: looks up an existing report. If VirusTotal hasn't scanned this
         URL before, we submit it for scanning and tell the user to
         check back in a minute (avoids needing to poll/wait in this
         simple version).
"""

import base64
import os
import re

import requests

VT_BASE = "https://www.virustotal.com/api/v3"

HASH_PATTERN = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")


def detect_target_type(target: str) -> str:
    """Returns 'hash' or 'url' based on what the input looks like."""
    if HASH_PATTERN.match(target.strip()):
        return "hash"
    return "url"


def _headers():
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "")
    return {"x-apikey": api_key}


def _url_id(url: str) -> str:
    # VirusTotal identifies URLs by the base64 (no padding) of the URL string.
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def lookup_hash(file_hash: str) -> dict:
    """Looks up a file hash directly. Returns stats + a human summary."""
    resp = requests.get(f"{VT_BASE}/files/{file_hash}", headers=_headers(), timeout=15)

    if resp.status_code == 404:
        return {"found": False, "message": "No record of this file hash on VirusTotal."}

    resp.raise_for_status()
    attributes = resp.json()["data"]["attributes"]
    stats = attributes.get("last_analysis_stats", {})
    return {
        "found": True,
        "target_type": "hash",
        "stats": stats,
        "meaningful_name": attributes.get("meaningful_name"),
    }


def lookup_url(url: str) -> dict:
    """Looks up an existing URL report, or submits it for scanning if new."""
    url_id = _url_id(url)
    resp = requests.get(f"{VT_BASE}/urls/{url_id}", headers=_headers(), timeout=15)

    if resp.status_code == 404:
        # Not scanned before — submit it, then tell the user to check back.
        submit = requests.post(
            f"{VT_BASE}/urls", headers=_headers(), data={"url": url}, timeout=15
        )
        submit.raise_for_status()
        return {
            "found": False,
            "message": "This URL hasn't been scanned before. It's been submitted — "
                       "try again in about a minute for results.",
        }

    resp.raise_for_status()
    attributes = resp.json()["data"]["attributes"]
    stats = attributes.get("last_analysis_stats", {})
    return {
        "found": True,
        "target_type": "url",
        "stats": stats,
    }


def summarize_verdict(stats: dict) -> str:
    """Turns raw engine counts into a short verdict label."""
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    if malicious > 0:
        return f"Flagged malicious by {malicious} security vendor(s)"
    if suspicious > 0:
        return f"Flagged suspicious by {suspicious} security vendor(s)"
    return "No vendors flagged this as malicious"
