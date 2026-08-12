/**
 * Reticle - Findings Panel Controller
 */

let allFindings = [];
let currentFilter = "all";

// Ensure we're in extension context
if (typeof browser === "undefined" && typeof chrome !== "undefined") {
  window.browser = chrome;
}

async function loadFindings() {
  const container = document.getElementById("findings-container");

  if (typeof browser === "undefined" || !browser.storage) {
    container.innerHTML = '<div class="empty-state"><p>Error: Extension API not available.<br>This page must be opened from the Reticle extension.</p></div>';
    return;
  }

  try {
    const data = await browser.storage.local.get("findings");
    allFindings = data.findings || [];
  } catch (e) {
    try {
      const response = await browser.runtime.sendMessage({ type: "findings-get-all" });
      if (response && response.findings) {
        allFindings = response.findings;
      }
    } catch (e2) {
      allFindings = [];
    }
  }

  renderSummary();
  renderFindings();
}

function renderSummary() {
  const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  allFindings.forEach(f => { if (summary[f.severity] !== undefined) summary[f.severity]++; });

  document.getElementById("summary-bar").innerHTML = Object.entries(summary).map(([sev, count]) => `
    <div class="summary-item ${sev}">
      <div class="summary-count">${count}</div>
      <div class="summary-label">${sev}</div>
    </div>
  `).join("");
}

function renderFindings() {
  const container = document.getElementById("findings-container");
  let filtered = allFindings;
  if (currentFilter !== "all") {
    filtered = allFindings.filter(f => f.severity === currentFilter);
  }

  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  filtered.sort((a, b) => (order[a.severity] || 4) - (order[b.severity] || 4));

  if (filtered.length === 0) {
    container.innerHTML = '<div class="empty-state"><p>No findings match the current filter.</p></div>';
    return;
  }

  container.innerHTML = filtered.map(f => `
    <div class="finding-card ${f.severity}">
      <div class="finding-header">
        <div class="finding-title">${escapeHtml(f.title)}</div>
        <span class="severity-tag ${f.severity}">${f.severity}</span>
      </div>
      <div class="finding-description">${escapeHtml(f.description)}</div>
      <div class="finding-url">${escapeHtml(f.url)}</div>
      ${f.evidence ? `<div class="finding-evidence">${escapeHtml(f.evidence)}</div>` : ""}
      <div class="finding-meta">
        <span>Category: ${escapeHtml(f.category)}</span>
        <span>Module: ${f.module}</span>
        <span>Status: ${f.status}</span>
        <span>${new Date(f.timestamp).toLocaleString()}</span>
      </div>
      <div class="finding-actions">
        <button class="btn" onclick="markStatus('${f.id}', 'confirmed')">Confirm</button>
        <button class="btn" onclick="markStatus('${f.id}', 'false_positive')">False Positive</button>
        <button class="btn" onclick="removeFinding('${f.id}')">Delete</button>
      </div>
    </div>
  `).join("");
}

async function markStatus(id, status) {
  try {
    const data = await browser.storage.local.get("findings");
    const findings = data.findings || [];
    const finding = findings.find(f => f.id === id);
    if (finding) {
      finding.status = status;
      await browser.storage.local.set({ findings });
    }
  } catch (e) {}
  loadFindings();
}

async function removeFinding(id) {
  try {
    const data = await browser.storage.local.get("findings");
    let findings = data.findings || [];
    findings = findings.filter(f => f.id !== id);
    await browser.storage.local.set({ findings });
  } catch (e) {}
  loadFindings();
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str || "";
  return div.innerHTML;
}

// Filter buttons
document.getElementById("filters").addEventListener("click", (e) => {
  if (e.target.classList.contains("filter-btn")) {
    document.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
    e.target.classList.add("active");
    currentFilter = e.target.dataset.filter;
    renderFindings();
  }
});

// Controls
document.getElementById("refresh-btn").addEventListener("click", loadFindings);

document.getElementById("export-json-btn").addEventListener("click", async () => {
  const jsonData = JSON.stringify({
    tool: "Reticle",
    version: "1.0.0",
    exportDate: new Date().toISOString(),
    findings: allFindings,
  }, null, 2);
  try {
    await browser.runtime.sendMessage({
      type: "download-data",
      content: jsonData,
      filename: "reticle-findings.json",
      mimeType: "application/json",
    });
  } catch (e) {
    const blob = new Blob([jsonData], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "reticle-findings.json"; a.click();
    URL.revokeObjectURL(url);
  }
});

document.getElementById("export-csv-btn").addEventListener("click", async () => {
  const headers = "ID,Severity,Category,Title,URL,Module,Status,Timestamp,Description,Evidence\n";
  const rows = allFindings.map(f => {
    const esc = (s) => (s || "").replace(/"/g, '""').replace(/\r?\n/g, " | ");
    return `"${f.id}","${f.severity}","${f.category}","${esc(f.title)}","${esc(f.url)}","${f.module}","${f.status}","${new Date(f.timestamp).toISOString()}","${esc(f.description)}","${esc(f.evidence)}"`;
  }).join("\n");
  const csvData = headers + rows;
  try {
    await browser.runtime.sendMessage({
      type: "download-data",
      content: csvData,
      filename: "reticle-findings.csv",
      mimeType: "text/csv",
    });
  } catch (e) {
    const blob = new Blob([csvData], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "reticle-findings.csv"; a.click();
    URL.revokeObjectURL(url);
  }
});

// Initial load
loadFindings();
