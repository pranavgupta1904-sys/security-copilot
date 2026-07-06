"""
db.py — SQLite persistence layer for Security Copilot
--------------------------------------------------------
Everything the app saves (chat turns, generated reports, scan results)
goes through this module. Keeping database code separate from app.py
is a common pattern: it means app.py only deals with web requests, and
this file only deals with storage.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent / "security_copilot.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # lets us access columns by name, e.g. row["message"]
    return conn


def init_db():
    """Create tables if they don't already exist. Safe to call every startup."""
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS chat_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            user_message TEXT NOT NULL,
            bot_reply TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            findings_json TEXT NOT NULL,
            report_text TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            target TEXT NOT NULL,
            target_type TEXT NOT NULL,
            verdict TEXT NOT NULL,
            explanation TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def save_chat(user_message: str, bot_reply: str):
    conn = get_connection()
    conn.execute(
        "INSERT INTO chat_history (created_at, user_message, bot_reply) VALUES (?, ?, ?)",
        (_now(), user_message, bot_reply),
    )
    conn.commit()
    conn.close()


def save_report(findings_json: str, report_text: str):
    conn = get_connection()
    conn.execute(
        "INSERT INTO reports (created_at, findings_json, report_text) VALUES (?, ?, ?)",
        (_now(), findings_json, report_text),
    )
    conn.commit()
    conn.close()


def save_scan(target: str, target_type: str, verdict: str, explanation: str):
    conn = get_connection()
    conn.execute(
        "INSERT INTO scans (created_at, target, target_type, verdict, explanation) VALUES (?, ?, ?, ?, ?)",
        (_now(), target, target_type, verdict, explanation),
    )
    conn.commit()
    conn.close()


def get_recent_history(limit: int = 10):
    """Returns the most recent chats, reports, and scans, newest first."""
    conn = get_connection()

    chats = conn.execute(
        "SELECT * FROM chat_history ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    reports = conn.execute(
        "SELECT * FROM reports ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    scans = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()

    conn.close()

    return {
        "chats": [dict(row) for row in chats],
        "reports": [dict(row) for row in reports],
        "scans": [dict(row) for row in scans],
    }
