// ---------- Tab switching ----------
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(btn.dataset.tab).classList.add("active");

    if (btn.dataset.tab === "history") {
      loadHistory();
    }
  });
});

// ---------- Chat ----------
const chatForm = document.getElementById("chatForm");
const chatInput = document.getElementById("chatInput");
const chatLog = document.getElementById("chatLog");

function addMessage(text, cls) {
  const div = document.createElement("div");
  div.className = `msg ${cls}`;
  div.textContent = text;
  chatLog.appendChild(div);
  chatLog.scrollTop = chatLog.scrollHeight;
}

chatForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const message = chatInput.value.trim();
  if (!message) return;

  addMessage(message, "user");
  chatInput.value = "";
  chatInput.disabled = true;

  try {
    const res = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message }),
    });
    const data = await res.json();
    if (data.error) {
      addMessage(`Error: ${data.error}`, "error");
    } else {
      addMessage(data.reply, "bot");
    }
  } catch (err) {
    addMessage("Could not reach the server. Is app.py running?", "error");
  } finally {
    chatInput.disabled = false;
    chatInput.focus();
  }
});

// ---------- Report builder ----------
const findingForm = document.getElementById("findingForm");
const issueInput = document.getElementById("issueInput");
const severityInput = document.getElementById("severityInput");
const findingsList = document.getElementById("findingsList");
const generateBtn = document.getElementById("generateBtn");
const reportOutput = document.getElementById("reportOutput");

let findings = []; // list of {issue, severity} -- this is your "data structure" from Python class, JS-side

function renderFindings() {
  findingsList.innerHTML = "";
  findings.forEach((f, i) => {
    const li = document.createElement("li");
    li.innerHTML = `
      <span>${f.issue} <span class="sev sev-${f.severity}">${f.severity}</span></span>
      <button class="remove-btn" data-index="${i}">✕</button>
    `;
    findingsList.appendChild(li);
  });
  generateBtn.disabled = findings.length === 0;
}

findingForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const issue = issueInput.value.trim();
  if (!issue) return;
  findings.push({ issue, severity: severityInput.value });
  issueInput.value = "";
  renderFindings();
});

findingsList.addEventListener("click", (e) => {
  if (e.target.classList.contains("remove-btn")) {
    const i = Number(e.target.dataset.index);
    findings.splice(i, 1);
    renderFindings();
  }
});

generateBtn.addEventListener("click", async () => {
  generateBtn.disabled = true;
  generateBtn.textContent = "Generating…";
  reportOutput.textContent = "";

  try {
    const res = await fetch("/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ findings }),
    });
    const data = await res.json();
    if (data.error) {
      reportOutput.textContent = `Error: ${data.error}`;
    } else {
      // Very small markdown-ish rendering: turn ## headers and | tables into HTML
      reportOutput.innerHTML = simpleMarkdownToHtml(data.report);
    }
  } catch (err) {
    reportOutput.textContent = "Could not reach the server. Is app.py running?";
  } finally {
    generateBtn.disabled = false;
    generateBtn.textContent = "Generate report";
  }
});

function simpleMarkdownToHtml(md) {
  // Minimal renderer: headers, bold, and pipe-tables. Good enough for this project;
  // swap in a real library like 'marked' later if you want full markdown support.
  let html = md
    .replace(/^## (.*)$/gm, "<h2>$1</h2>")
    .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>");

  // crude table handling
  const lines = html.split("\n");
  let out = [];
  let inTable = false;
  for (let line of lines) {
    if (line.trim().startsWith("|")) {
      if (!inTable) { out.push("<table>"); inTable = true; }
      if (/^\|[\s-]+\|/.test(line)) continue; // skip separator row
      const cells = line.split("|").filter((c) => c.trim() !== "");
      out.push("<tr>" + cells.map((c) => `<td>${c.trim()}</td>`).join("") + "</tr>");
    } else {
      if (inTable) { out.push("</table>"); inTable = false; }
      out.push(line);
    }
  }
  if (inTable) out.push("</table>");
  return out.join("\n");
}

// ---------- Scan (VirusTotal) ----------
const scanForm = document.getElementById("scanForm");
const scanInput = document.getElementById("scanInput");
const scanOutput = document.getElementById("scanOutput");

scanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const target = scanInput.value.trim();
  if (!target) return;

  scanOutput.textContent = "Checking…";

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target }),
    });
    const data = await res.json();

    if (data.error) {
      scanOutput.textContent = `Error: ${data.error}`;
      return;
    }

    let badgeClass = "verdict-unknown";
    if (/malicious|suspicious/i.test(data.verdict)) badgeClass = "verdict-flagged";
    else if (/no vendors flagged/i.test(data.verdict)) badgeClass = "verdict-clean";

    scanOutput.innerHTML = `
      <div class="verdict-badge ${badgeClass}">${data.verdict}</div>
      <p>${data.explanation}</p>
    `;
  } catch (err) {
    scanOutput.textContent = "Could not reach the server. Is app.py running?";
  }
});

// ---------- History ----------
const historyOutput = document.getElementById("historyOutput");

async function loadHistory() {
  historyOutput.innerHTML = "<p class=\"sub\">Loading…</p>";
  try {
    const res = await fetch("/api/history");
    const data = await res.json();

    const section = (title, items, renderItem) => {
      if (items.length === 0) return "";
      return `
        <div class="history-group">
          <h2>${title}</h2>
          ${items.map(renderItem).join("")}
        </div>
      `;
    };

    const html =
      section("Recent questions", data.chats, (c) => `
        <div class="history-item">
          <div class="meta">${c.created_at}</div>
          <strong>Q:</strong> ${c.user_message}<br>
          <strong>A:</strong> ${c.bot_reply}
        </div>
      `) +
      section("Recent reports", data.reports, (r) => `
        <div class="history-item">
          <div class="meta">${r.created_at}</div>
          ${r.report_text.slice(0, 200)}${r.report_text.length > 200 ? "…" : ""}
        </div>
      `) +
      section("Recent scans", data.scans, (s) => `
        <div class="history-item">
          <div class="meta">${s.created_at} · ${s.target_type}</div>
          <strong>${s.target}</strong> — ${s.verdict}
        </div>
      `);

    historyOutput.innerHTML = html || "<p class=\"sub\">Nothing yet — try the Ask, Report, or Scan tabs.</p>";
  } catch (err) {
    historyOutput.innerHTML = "<p class=\"sub\">Could not load history.</p>";
  }
}
