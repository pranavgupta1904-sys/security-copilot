# Security Copilot — Beginner Build Guide


🔗 **Live demo:** https://security-copilot.onrender.com 

A small web app with four features:
1. **Ask** — a chatbot that answers cybersecurity questions
2. **Report** — turns a checklist of findings into a written vulnerability report
3. **Scan** — checks a real URL or file hash against VirusTotal (an actual
   threat-intel database), then has the LLM explain the result in plain language
4. **History** — everything above is saved to a local SQLite database, so past
   chats, reports, and scans survive a page refresh

Groq powers the AI parts (genuinely free tier, no credit card, ever).
VirusTotal powers the real security-scanning part (also has a free tier).
This guide assumes you have **never** set up a Python web project before —
every step is spelled out.

---

## Part 0 — What's in this folder

```
security-copilot/
├── app.py              ← Python backend (the "brain" — routes + prompts)
├── db.py                ← SQLite persistence (saves chats/reports/scans)
├── virustotal.py          ← Real threat-intel lookups (URL/hash scanning)
├── templates/
│   └── index.html      ← the page structure (four tabs)
├── static/
│   ├── style.css        ← the look
│   ├── script.js         ← the interactivity
│   └── favicon.svg        ← browser tab icon
├── tests/
│   └── test_app.py        ← pytest suite (14 tests, all mocked — no API calls)
├── requirements.txt      ← list of Python packages this needs
├── .env.example          ← template for your secret API keys
└── .gitignore             ← tells Git which files to never upload
```

---

## Part 1 — Install the tools you need

1. **Install Python** (if you don't have it): go to python.org/downloads,
   download the latest version, and run the installer.
   - On Windows: tick "Add Python to PATH" during install.
   - Check it worked: open a terminal (Command Prompt / Terminal) and type
     `python --version` — you should see something like `Python 3.12.x`.

2. **Install VS Code** (a free code editor): code.visualstudio.com.
   Open this project folder inside it (`File → Open Folder`).

3. **Get a free Groq API key**:
   - Go to console.groq.com and sign in (email or Google account).
   - Click "API Keys" in the left sidebar → "Create API Key".
   - Copy the key somewhere safe. No credit card is ever asked for on the free tier.

4. **Get a free VirusTotal API key** (powers the Scan tab):
   - Go to virustotal.com and create a free account.
   - Click your profile icon (top right) → "API Key".
   - Copy the key somewhere safe. The free tier allows a modest number of
     lookups per minute/day — plenty for a personal project.

---

## Part 2 — Set up the project on your computer

Open a terminal **inside the project folder** (in VS Code: Terminal → New Terminal).

1. **Create a virtual environment** (an isolated space for this project's packages):
   ```bash
   python -m venv venv
   ```

2. **Activate it:**
   - Windows: `venv\Scripts\activate`
   - Mac/Linux: `source venv/bin/activate`

   You'll know it worked because your terminal line now starts with `(venv)`.

3. **Install the required packages:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Add your API keys:**
   - Duplicate `.env.example` and rename the copy to `.env`
   - Open `.env` and replace both `your-key-here` placeholders with your real
     Groq key and VirusTotal key
   - This file is listed in `.gitignore`, so it will never accidentally get uploaded anywhere

---

## Part 3 — Run it locally

```bash
python app.py
```

You should see something like:
```
* Running on http://127.0.0.1:5000
```

Open that address in your browser. You now have a working app on your own machine.

- Try the **Ask** tab: type a question like "Is it safe to reuse passwords?"
- Try the **Report** tab: add 2-3 findings (e.g. "No 2FA enabled", severity High)
  then click "Generate report"
- Try the **Scan** tab: paste a URL (e.g. `google.com`) or a file hash, and see
  a real VirusTotal lookup get explained in plain language
- Try the **History** tab: refresh the page — your past chats, reports, and
  scans should still be there, since they're saved in a local SQLite database

If something breaks, read the error in the terminal — it usually tells you exactly
what's wrong (most common issue: forgetting to activate `venv`, or a typo in `.env`).

**Run the test suite** (optional, but a great habit to build):
```bash
pytest
```
You should see `14 passed`. These tests mock out Groq and VirusTotal, so they
run in under a second and don't need real API keys or a network connection —
that's deliberate, so you can verify your *logic* is correct independent of
whether an external service is up.

---

## Part 4 — Understand how it works (so it's really *your* project)

- **`app.py`** has four "routes" (URLs your front end can call):
  - `/api/chat` takes a question, wraps it with a system prompt, sends it to Groq
  - `/api/report` takes your list of findings and asks the LLM to format them
    into a structured Markdown report
  - `/api/scan` takes a URL or file hash, looks it up on VirusTotal (real
    antivirus-engine data — not the LLM guessing), then asks the LLM to
    explain the raw result in plain language
  - `/api/history` reads everything back out of the database
- **`db.py`** is a separate module that owns all database code — `app.py`
  never touches SQL directly. This separation ("app.py handles web requests,
  db.py handles storage") is a common real-world pattern worth recognizing.
- **`virustotal.py`** is the "real security feature" — it calls an actual
  threat-intelligence API instead of just asking an LLM whether something
  looks suspicious. This is the layer that goes beyond prompting.
- **The system prompts** (`CHAT_SYSTEM_PROMPT`, `REPORT_SYSTEM_PROMPT`,
  `SCAN_SYSTEM_PROMPT` in `app.py`) are the actual prompt engineering part of
  this project. Try editing them and see how the output changes.
- **`tests/test_app.py`** tests your routes and logic without ever calling a
  real API — it substitutes ("mocks") fake Groq/VirusTotal responses so tests
  are fast, free, and don't break if those services are down.

---

## Part 5 — Put it on GitHub

1. Create a free account at github.com if you don't have one.
2. Create a new repository (button top-right → "New repository"). Name it
   `security-copilot`. Leave it empty (no README, no .gitignore — you already have those).
3. Back in your terminal:
   ```bash
   git init
   git add .
   git commit -m "First version of Security Copilot"
   git branch -M main
   git remote add origin https://github.com/YOUR-USERNAME/security-copilot.git
   git push -u origin main
   ```
   Replace `YOUR-USERNAME` with your actual GitHub username.

Because `.env` is in `.gitignore`, your API key stays private and never gets uploaded.

---

## Part 6 — Deploy it live (free)

Using **Render** (render.com) — beginner-friendly, has a free tier:

1. Sign up at render.com and connect your GitHub account.
2. Click "New" → "Web Service".
3. Pick your `security-copilot` repository.
4. Fill in:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app`
5. Under "Environment Variables", add both:
   - Key: `GROQ_API_KEY` → Value: your real Groq key
   - Key: `VIRUSTOTAL_API_KEY` → Value: your real VirusTotal key
6. Click "Create Web Service".

Render will build and deploy automatically. After a few minutes you'll get a
live URL like `https://security-copilot.onrender.com` — that's your deployed site.

**Note:** the free tier "sleeps" after inactivity, so the first visit after a
while can take ~30 seconds to wake up. That's normal and fine for a portfolio project.

**Note on the database:** Render's free tier doesn't guarantee your SQLite
file survives every redeploy (the disk can reset). That's fine for a learning
project — history will still work between requests while the app is running,
it just isn't guaranteed to survive forever on the free tier. A future upgrade
would be to use Render's free PostgreSQL add-on instead for permanent storage.

---

## Time estimate

| Task | Time |
|---|---|
| Install tools + get API key | 20–30 min |
| Local setup (Part 2–3) | 20–30 min |
| Understand the code (Part 4) | 1–2 hrs |
| Customize prompts / tweak design | 1–3 hrs (optional but recommended) |
| GitHub + deploy (Part 5–6) | 20–30 min |
| **Total** | **~3–6 hours**, spread over 1–2 days is very reasonable |

---

## Ideas to extend it later

- Add a rate limit so one person can't rack up API costs
- Let users download the report as a PDF
- Add simple login so each user's history is private
- Poll VirusTotal automatically when a URL was just submitted (right now the
  Scan tab tells the user to check back in a minute rather than waiting live)
- Swap SQLite for PostgreSQL (e.g. Render's free tier) for storage that
  survives redeploys permanently
