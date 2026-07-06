"""
Security Copilot — Flask backend
----------------------------------
Four features, four endpoints:
  1. /api/chat     -> answers cybersecurity questions (chatbot)
  2. /api/report   -> turns a checklist of findings into a written report
  3. /api/scan     -> checks a URL or file hash against VirusTotal, then
                      has the LLM explain the result in plain language
  4. /api/history  -> returns recent chats, reports, and scans from the
                      database, so past activity isn't lost on refresh

The "prompt engineering" work is the *_SYSTEM_PROMPT strings below — that's
what shapes tone, scope, and format. The "real security" work is virustotal.py,
which queries an actual threat-intel database instead of just asking an LLM
whether something looks suspicious.
"""

import json
import os

from flask import Flask, request, jsonify, render_template
from groq import Groq
from dotenv import load_dotenv

import db
import virustotal

load_dotenv()  # reads variables from a local .env file when running on your own machine

app = Flask(__name__)
db.init_db()  # creates the SQLite tables on first run; safe to call every time

# The client automatically looks for GROQ_API_KEY in your environment.
# Never type your key directly into this file.
client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

MODEL = "llama-3.3-70b-versatile"  # fast, free-tier, good general quality


# ---------------------------------------------------------------------------
# PROMPT 1: the chatbot's "personality" and boundaries
# ---------------------------------------------------------------------------
CHAT_SYSTEM_PROMPT = """You are Security Copilot, a friendly cybersecurity awareness assistant \
built for beginners and non-technical users.

Rules you must follow:
- Only answer questions related to cybersecurity, online safety, and digital privacy.
- If asked something unrelated, politely redirect the user back to security topics.
- Never provide instructions for hacking, exploiting, or attacking systems, even \
  hypothetically or "for education."
- Explain concepts in plain language first, then add technical detail only if useful.
- Keep answers under 150 words unless the user asks for more depth.
- Use a warm, encouraging tone — many users are anxious about security and are \
  worried about looking uninformed.
"""

# ---------------------------------------------------------------------------
# PROMPT 2: turns a list of findings into a structured report
# ---------------------------------------------------------------------------
REPORT_SYSTEM_PROMPT = """You are a security analyst assistant. You will receive a list of \
security findings as JSON. Turn them into a clear, professional vulnerability report.

Output using exactly this structure, in Markdown:

## Executive Summary
(2-3 sentences, plain language, no jargon)

## Overall Risk Level
(Low / Medium / High / Critical — pick one, with a one-line justification)

## Findings
(A table: Finding | Severity | Why it matters)

## Recommendations
(A numbered, prioritized action list — most urgent first)

Do not invent findings that were not provided. Do not add extra sections.
"""

# ---------------------------------------------------------------------------
# PROMPT 3: explains a raw VirusTotal verdict in plain language
# ---------------------------------------------------------------------------
SCAN_SYSTEM_PROMPT = """You are a security analyst assistant. You will receive raw detection \
statistics from VirusTotal (a threat-intelligence service that runs a file or URL through \
70+ antivirus engines). Explain the result in 2-4 plain-language sentences for a \
non-technical user.

Rules:
- Do not repeat the raw numbers verbatim; translate them into a plain verdict and what it means.
- If the result looks dangerous, say what the user should do next (e.g. do not open/visit it).
- If the result looks clean, briefly note that no detections don't guarantee 100% safety.
- Keep it calm and factual — do not use alarming language beyond what the data supports.
"""


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/chat", methods=["POST"])
def chat():
    data = request.get_json(force=True)
    user_message = (data.get("message") or "").strip()

    if not user_message:
        return jsonify({"error": "Message cannot be empty."}), 400

    try:
        response = client.chat.completions.create(
            model=MODEL,
            max_tokens=500,
            messages=[
                {"role": "system", "content": CHAT_SYSTEM_PROMPT},
                {"role": "user", "content": user_message},
            ],
        )
        reply = response.choices[0].message.content
        db.save_chat(user_message, reply)
        return jsonify({"reply": reply})
    except Exception as e:
        # In a real app you'd log this properly; for a learning project,
        # returning the error message helps you debug.
        return jsonify({"error": str(e)}), 500


@app.route("/api/report", methods=["POST"])
def report():
    data = request.get_json(force=True)
    findings = data.get("findings", [])

    if not findings:
        return jsonify({"error": "Add at least one finding first."}), 400

    # findings arrives as a list of dicts, e.g.
    # [{"issue": "No 2FA enabled", "severity": "High"}, ...]
    findings_text = "\n".join(
        f"- {f['issue']} (severity noted by user: {f['severity']})" for f in findings
    )

    try:
        response = client.chat.completions.create(
            model=MODEL,
            max_tokens=800,
            messages=[
                {"role": "system", "content": REPORT_SYSTEM_PROMPT},
                {"role": "user", "content": f"Findings:\n{findings_text}"},
            ],
        )
        report_text = response.choices[0].message.content
        db.save_report(json.dumps(findings), report_text)
        return jsonify({"report": report_text})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(force=True)
    target = (data.get("target") or "").strip()

    if not target:
        return jsonify({"error": "Enter a URL or file hash first."}), 400

    target_type = virustotal.detect_target_type(target)

    try:
        result = virustotal.lookup_hash(target) if target_type == "hash" else virustotal.lookup_url(target)
    except Exception as e:
        return jsonify({"error": f"VirusTotal lookup failed: {e}"}), 500

    if not result.get("found"):
        # Nothing to explain yet (not found, or just submitted for scanning)
        return jsonify({"verdict": "Unknown", "explanation": result["message"]})

    stats = result["stats"]
    verdict = virustotal.summarize_verdict(stats)

    try:
        response = client.chat.completions.create(
            model=MODEL,
            max_tokens=300,
            messages=[
                {"role": "system", "content": SCAN_SYSTEM_PROMPT},
                {"role": "user", "content": f"Target: {target}\nRaw stats: {stats}"},
            ],
        )
        explanation = response.choices[0].message.content
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    db.save_scan(target, target_type, verdict, explanation)
    return jsonify({"verdict": verdict, "explanation": explanation, "stats": stats})


@app.route("/api/history")
def history():
    limit = request.args.get("limit", default=10, type=int)
    return jsonify(db.get_recent_history(limit=limit))


if __name__ == "__main__":
    # debug=True auto-reloads while you edit code. Turn this off before deploying.
    app.run(debug=True, port=5000)
