"""
tests/test_app.py — basic test suite for Security Copilot
--------------------------------------------------------------
Run with:  pytest

These tests mock all external calls (Groq, VirusTotal) so they run fast,
free, and without needing real API keys. That's a deliberate choice: unit
tests should test *your* logic, not a third-party service's availability.

Each test uses a temporary SQLite database (see the `temp_db` fixture) so
tests never touch or pollute your real security_copilot.db file.
"""

import json
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import db as db_module


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """Point the db module at a throwaway database file for each test."""
    test_db_path = tmp_path / "test.db"
    monkeypatch.setattr(db_module, "DB_PATH", test_db_path)
    db_module.init_db()
    yield test_db_path


@pytest.fixture
def client(temp_db, monkeypatch):
    """A Flask test client with a fake API key set, so app startup doesn't fail."""
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")

    import app as app_module
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as test_client:
        yield test_client


# ---------------------------------------------------------------------------
# Basic route sanity checks
# ---------------------------------------------------------------------------

def test_home_page_loads(client):
    response = client.get("/")
    assert response.status_code == 200


def test_chat_rejects_empty_message(client):
    response = client.post("/api/chat", json={"message": ""})
    assert response.status_code == 400
    assert "error" in response.get_json()


def test_report_rejects_empty_findings(client):
    response = client.post("/api/report", json={"findings": []})
    assert response.status_code == 400
    assert "error" in response.get_json()


def test_scan_rejects_empty_target(client):
    response = client.post("/api/scan", json={"target": ""})
    assert response.status_code == 400
    assert "error" in response.get_json()


# ---------------------------------------------------------------------------
# Chat endpoint, with the Groq call mocked out
# ---------------------------------------------------------------------------

def _mock_groq_response(text):
    """Builds a fake Groq response object shaped like the real SDK's response."""
    mock_choice = MagicMock()
    mock_choice.message.content = text
    mock_response = MagicMock()
    mock_response.choices = [mock_choice]
    return mock_response


def test_chat_returns_reply_and_saves_to_db(client, temp_db):
    with patch("app.client.chat.completions.create") as mock_create:
        mock_create.return_value = _mock_groq_response("Yes, always use 2FA.")

        response = client.post("/api/chat", json={"message": "Should I use 2FA?"})

        assert response.status_code == 200
        assert response.get_json()["reply"] == "Yes, always use 2FA."

    # Confirm it was actually saved to the database, not just returned
    history = db_module.get_recent_history(limit=5)
    assert len(history["chats"]) == 1
    assert history["chats"][0]["user_message"] == "Should I use 2FA?"


def test_report_returns_markdown_and_saves_to_db(client, temp_db):
    findings = [{"issue": "No 2FA enabled", "severity": "High"}]
    fake_report = "## Executive Summary\nSample report."

    with patch("app.client.chat.completions.create") as mock_create:
        mock_create.return_value = _mock_groq_response(fake_report)

        response = client.post("/api/report", json={"findings": findings})

        assert response.status_code == 200
        assert response.get_json()["report"] == fake_report

    history = db_module.get_recent_history(limit=5)
    assert len(history["reports"]) == 1
    assert json.loads(history["reports"][0]["findings_json"]) == findings


# ---------------------------------------------------------------------------
# Scan endpoint, with both VirusTotal and Groq mocked out
# ---------------------------------------------------------------------------

def test_scan_hash_clean_result(client, temp_db):
    clean_stats = {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 2}

    with patch("app.virustotal.lookup_hash") as mock_lookup, \
         patch("app.client.chat.completions.create") as mock_create:

        mock_lookup.return_value = {"found": True, "target_type": "hash", "stats": clean_stats}
        mock_create.return_value = _mock_groq_response("This file looks clean.")

        fake_sha256 = "a" * 64
        response = client.post("/api/scan", json={"target": fake_sha256})

        assert response.status_code == 200
        body = response.get_json()
        assert "No vendors flagged" in body["verdict"]
        assert body["explanation"] == "This file looks clean."


def test_scan_hash_malicious_result(client, temp_db):
    bad_stats = {"malicious": 45, "suspicious": 3, "harmless": 20, "undetected": 2}

    with patch("app.virustotal.lookup_hash") as mock_lookup, \
         patch("app.client.chat.completions.create") as mock_create:

        mock_lookup.return_value = {"found": True, "target_type": "hash", "stats": bad_stats}
        mock_create.return_value = _mock_groq_response("This file is dangerous, do not open it.")

        fake_sha256 = "b" * 64
        response = client.post("/api/scan", json={"target": fake_sha256})

        assert response.status_code == 200
        body = response.get_json()
        assert "malicious" in body["verdict"].lower()


def test_scan_saves_to_history(client, temp_db):
    stats = {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 2}

    with patch("app.virustotal.lookup_hash") as mock_lookup, \
         patch("app.client.chat.completions.create") as mock_create:

        mock_lookup.return_value = {"found": True, "target_type": "hash", "stats": stats}
        mock_create.return_value = _mock_groq_response("Looks safe.")

        client.post("/api/scan", json={"target": "c" * 64})

    history = db_module.get_recent_history(limit=5)
    assert len(history["scans"]) == 1
    assert history["scans"][0]["target"] == "c" * 64


# ---------------------------------------------------------------------------
# virustotal.py unit tests (no network calls, pure logic)
# ---------------------------------------------------------------------------

import virustotal


def test_detect_target_type_hash():
    assert virustotal.detect_target_type("a" * 64) == "hash"  # SHA256 length
    assert virustotal.detect_target_type("a" * 40) == "hash"  # SHA1 length
    assert virustotal.detect_target_type("a" * 32) == "hash"  # MD5 length


def test_detect_target_type_url():
    assert virustotal.detect_target_type("https://example.com") == "url"
    assert virustotal.detect_target_type("example.com/page") == "url"


def test_summarize_verdict_clean():
    stats = {"malicious": 0, "suspicious": 0}
    assert "No vendors flagged" in virustotal.summarize_verdict(stats)


def test_summarize_verdict_malicious():
    stats = {"malicious": 12, "suspicious": 1}
    verdict = virustotal.summarize_verdict(stats)
    assert "malicious" in verdict.lower()
    assert "12" in verdict


# ---------------------------------------------------------------------------
# History endpoint
# ---------------------------------------------------------------------------

def test_history_endpoint_returns_empty_lists_when_nothing_saved(client):
    response = client.get("/api/history")
    assert response.status_code == 200
    body = response.get_json()
    assert body["chats"] == []
    assert body["reports"] == []
    assert body["scans"] == []
