/**
 * Reticle - Tools Panel Controller
 * Manages all tool panel interactions.
 */

document.addEventListener("DOMContentLoaded", () => {
  // ── Navigation ──
  const navItems = document.querySelectorAll(".nav-item");
  const panels = document.querySelectorAll(".panel");

  navItems.forEach((item) => {
    item.addEventListener("click", () => {
      navItems.forEach((n) => n.classList.remove("active"));
      panels.forEach((p) => p.classList.remove("active"));
      item.classList.add("active");
      document.getElementById(`panel-${item.dataset.panel}`).classList.add("active");
    });
  });

  // ── Helper: send message to background ──
  function send(type, data = {}) {
    return browser.runtime.sendMessage({ type, ...data });
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str || "";
    return div.innerHTML;
  }

  function statusClass(code) {
    if (code >= 200 && code < 300) return "status-2xx";
    if (code >= 300 && code < 400) return "status-3xx";
    if (code >= 400 && code < 500) return "status-4xx";
    if (code >= 500) return "status-5xx";
    return "status-0";
  }

  function formatSize(bytes) {
    if (!bytes) return "-";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / 1048576).toFixed(1) + " MB";
  }

  // ══════════════════════════════════════════
  // HTTP LOGGER
  // ══════════════════════════════════════════

  const loggerTbody = document.getElementById("logger-tbody");
  const loggerDetail = document.getElementById("logger-detail");
  const loggerDetailText = document.getElementById("logger-detail-text");
  const loggerStats = document.getElementById("logger-stats");

  async function refreshLogger() {
    const filter = {};
    const urlFilter = document.getElementById("logger-filter-url").value;
    const methodFilter = document.getElementById("logger-filter-method").value;
    const statusFilter = document.getElementById("logger-filter-status").value;

    if (urlFilter) filter.urlContains = urlFilter;
    if (methodFilter) filter.method = methodFilter;
    if (statusFilter) {
      const base = parseInt(statusFilter) * 100;
      filter.statusRange = [base, base + 99];
    }
    filter.limit = 500;

    const response = await send("logger-get-entries", { filter });
    const entries = response.entries || [];

    loggerTbody.innerHTML = entries.map((e) => `
      <tr data-id="${e.id}">
        <td>${e.id}</td>
        <td><strong>${e.method}</strong></td>
        <td title="${escapeHtml(e.url)}">${escapeHtml(truncateUrl(e.url))}</td>
        <td class="${statusClass(e.statusCode)}">${e.statusCode || "ERR"}</td>
        <td>${formatSize(e.contentLength)}</td>
        <td>${e.duration}ms</td>
        <td><button class="btn btn-sm send-to-repeater" data-id="${e.id}">→ Repeater</button></td>
      </tr>
    `).join("");

    // Click row to show detail
    loggerTbody.querySelectorAll("tr").forEach((row) => {
      row.addEventListener("click", (ev) => {
        if (ev.target.classList.contains("send-to-repeater")) return;
        showLoggerDetail(parseInt(row.dataset.id));
      });
    });

    // Send to repeater buttons
    loggerTbody.querySelectorAll(".send-to-repeater").forEach((btn) => {
      btn.addEventListener("click", () => sendToRepeater(parseInt(btn.dataset.id)));
    });

    // Update stats
    const stats = await send("logger-get-stats");
    if (stats) {
      loggerStats.textContent = `Total: ${stats.totalRequests} requests | Size: ${formatSize(stats.totalSize)}`;
    }
  }

  function truncateUrl(url) {
    return url.length > 80 ? url.substring(0, 80) + "..." : url;
  }

  async function showLoggerDetail(id) {
    const response = await send("logger-get-entry", { id });
    const entry = response.entry;
    if (!entry) return;

    loggerDetail.style.display = "block";
    const reqHeaders = (entry.requestHeaders || []).map((h) => `${h.name}: ${h.value}`).join("\n");
    const respHeaders = (entry.responseHeaders || []).map((h) => `${h.name}: ${h.value}`).join("\n");

    loggerDetailText.textContent = `── REQUEST ──\n${entry.method} ${entry.url}\n\n${reqHeaders}\n\n${entry.requestBody || "(no body)"}\n\n── RESPONSE ──\n${entry.statusLine}\n\n${respHeaders}`;
  }

  async function sendToRepeater(id) {
    const response = await send("logger-get-entry", { id });
    const entry = response.entry;
    if (!entry) return;

    // Switch to repeater panel
    navItems.forEach((n) => n.classList.remove("active"));
    panels.forEach((p) => p.classList.remove("active"));
    document.querySelector('[data-panel="repeater"]').classList.add("active");
    document.getElementById("panel-repeater").classList.add("active");

    // Populate repeater fields
    document.getElementById("repeater-method").value = entry.method;
    document.getElementById("repeater-url").value = entry.url;
    document.getElementById("repeater-headers").value =
      (entry.requestHeaders || []).map((h) => `${h.name}: ${h.value}`).join("\n");
    document.getElementById("repeater-body").value = entry.requestBody || "";
  }

  document.getElementById("logger-refresh").addEventListener("click", refreshLogger);
  document.getElementById("logger-clear").addEventListener("click", async () => {
    await send("logger-clear");
    refreshLogger();
  });
  document.getElementById("logger-export-har").addEventListener("click", async () => {
    const response = await send("logger-export-har");
    downloadData(JSON.stringify(response.data, null, 2), "reticle-traffic.har", "application/json");
  });

  // Auto-refresh logger
  setInterval(refreshLogger, 5000);
  refreshLogger();

  // ══════════════════════════════════════════
  // REPEATER
  // ══════════════════════════════════════════

  document.getElementById("repeater-send").addEventListener("click", async () => {
    const method = document.getElementById("repeater-method").value;
    const url = document.getElementById("repeater-url").value;
    const headersText = document.getElementById("repeater-headers").value;
    const body = document.getElementById("repeater-body").value;

    if (!url) return;

    const headers = headersText.split("\n").filter((l) => l.includes(":")).map((l) => {
      const idx = l.indexOf(":");
      return { name: l.substring(0, idx).trim(), value: l.substring(idx + 1).trim() };
    });

    const statusEl = document.getElementById("repeater-status");
    const contentEl = document.getElementById("repeater-response-content");
    const metaEl = document.getElementById("repeater-meta");

    statusEl.textContent = "Sending...";
    statusEl.className = "status-badge";

    const response = await send("repeater-send", {
      request: { method, url, headers, body: body || null },
      options: {},
    });

    const result = response.result;
    if (result.error) {
      statusEl.textContent = "Error";
      statusEl.className = "status-badge status-0";
      contentEl.textContent = result.error;
    } else if (result.response) {
      const r = result.response;
      statusEl.textContent = `${r.statusCode} ${r.statusText}`;
      statusEl.className = `status-badge ${statusClass(r.statusCode)}`;
      metaEl.textContent = `Duration: ${r.duration}ms | Size: ${formatSize(r.size)}`;

      const respHeaders = r.headers.map((h) => `${h.name}: ${h.value}`).join("\n");
      contentEl.textContent = `${respHeaders}\n\n${r.body}`;
    }

    loadRepeaterHistory();
  });

  // Repeater response tabs
  document.querySelectorAll("[data-rtab]").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll("[data-rtab]").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      // Tab content switching handled by the display logic above
    });
  });

  async function loadRepeaterHistory() {
    const response = await send("repeater-get-history");
    const history = response.history || [];
    const list = document.getElementById("repeater-history-list");

    list.innerHTML = history.slice(-20).reverse().map((h) => `
      <div class="history-item" data-id="${h.id}">
        <span>${h.request.method} ${truncateUrl(h.request.url)}</span>
        <span class="${statusClass(h.response?.statusCode || 0)}">${h.response?.statusCode || "ERR"} | ${h.response?.duration || 0}ms</span>
      </div>
    `).join("");
  }

  document.getElementById("repeater-clear").addEventListener("click", async () => {
    await send("repeater-clear-history");
    loadRepeaterHistory();
  });

  // ══════════════════════════════════════════
  // INTRUDER
  // ══════════════════════════════════════════

  let intruderPositions = [];

  document.getElementById("intruder-load-wordlist").addEventListener("click", async () => {
    const name = document.getElementById("intruder-wordlist").value;
    if (!name) return;
    const response = await send("intruder-get-wordlist", { name });
    if (response.wordlist) {
      document.getElementById("intruder-payloads").value = response.wordlist.join("\n");
    }
  });

  document.getElementById("intruder-start").addEventListener("click", async () => {
    const url = document.getElementById("intruder-url").value;
    if (!url) return;

    const method = document.getElementById("intruder-method").value;
    const body = document.getElementById("intruder-body").value;
    const payloadsText = document.getElementById("intruder-payloads").value;
    const attackType = document.getElementById("intruder-attack-type").value;
    const delay = parseInt(document.getElementById("intruder-delay").value) || 200;
    const timeout = parseInt(document.getElementById("intruder-timeout").value) || 15000;

    const payloads = payloadsText.split("\n").filter((l) => l.trim());
    if (payloads.length === 0) return alert("No payloads defined");

    // Auto-detect positions from URL params
    const positions = [];
    try {
      const urlObj = new URL(url);
      urlObj.searchParams.forEach((value, key) => {
        positions.push({ location: "url-param", name: key, original: value });
      });
    } catch (e) {}

    if (positions.length === 0) return alert("No positions detected. Add URL parameters to test.");

    document.getElementById("intruder-start").style.display = "none";
    document.getElementById("intruder-abort").style.display = "inline-block";
    document.getElementById("intruder-progress").style.display = "flex";
    document.getElementById("intruder-results-tbody").innerHTML = "";

    const response = await send("intruder-run", {
      config: {
        baseRequest: { method, url, headers: [], body: body || null },
        positions,
        payloads,
        attackType,
        options: { delayMs: delay, timeout },
      },
    });

    document.getElementById("intruder-start").style.display = "inline-block";
    document.getElementById("intruder-abort").style.display = "none";
    document.getElementById("intruder-progress").style.display = "none";

    if (response.results) {
      renderIntruderResults(response.results);
    }
  });

  document.getElementById("intruder-abort").addEventListener("click", () => {
    send("intruder-abort");
  });

  function renderIntruderResults(results) {
    const tbody = document.getElementById("intruder-results-tbody");
    tbody.innerHTML = results.map((r, i) => {
      const anomalyClass = r.anomalies && r.anomalies.length > 0 ? "anomaly" : "";
      const anomalyText = r.anomalies ? r.anomalies.map((a) => a.message).join("; ") : "";
      return `
        <tr class="${anomalyClass}">
          <td>${i + 1}</td>
          <td title="${escapeHtml(r.payloads?.join(', '))}">${escapeHtml((r.payloads || [])[0] || "").substring(0, 40)}</td>
          <td class="${statusClass(r.response?.statusCode || 0)}">${r.response?.statusCode || r.error || "ERR"}</td>
          <td>${r.response ? formatSize(r.response.size) : "-"}</td>
          <td>${r.duration || 0}ms</td>
          <td title="${escapeHtml(anomalyText)}">${r.anomalies?.length || 0}</td>
        </tr>
      `;
    }).join("");
  }

  document.getElementById("intruder-clear").addEventListener("click", () => {
    document.getElementById("intruder-results-tbody").innerHTML = "";
    send("intruder-clear");
  });

  // ══════════════════════════════════════════
  // SPIDER
  // ══════════════════════════════════════════

  document.getElementById("spider-start").addEventListener("click", async () => {
    const url = document.getElementById("spider-url").value;
    if (!url) return alert("Enter a start URL");

    const config = {
      maxDepth: parseInt(document.getElementById("spider-depth").value) || 5,
      maxPages: parseInt(document.getElementById("spider-max-pages").value) || 200,
      delayMs: parseInt(document.getElementById("spider-delay").value) || 300,
      respectRobotsTxt: document.getElementById("spider-robots").checked,
      parseJavaScript: document.getElementById("spider-js").checked,
    };

    document.getElementById("spider-start").style.display = "none";
    document.getElementById("spider-abort").style.display = "inline-block";
    document.getElementById("spider-status").style.display = "flex";
    document.getElementById("spider-status-text").textContent = "Crawling...";

    const response = await send("spider-crawl", { url, config });

    document.getElementById("spider-start").style.display = "inline-block";
    document.getElementById("spider-abort").style.display = "none";
    document.getElementById("spider-status").style.display = "none";

    if (response.results) {
      renderSpiderResults(response.results);
    }
  });

  document.getElementById("spider-abort").addEventListener("click", () => {
    send("spider-abort");
  });

  // Spider sub-tabs
  document.querySelectorAll("[data-stab]").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll("[data-stab]").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".stab-content").forEach((c) => c.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(`stab-${tab.dataset.stab}`).classList.add("active");
    });
  });

  function renderSpiderResults(results) {
    document.getElementById("spider-count-pages").textContent = results.sitemap?.length || 0;
    document.getElementById("spider-count-forms").textContent = results.forms?.length || 0;

    // Sitemap
    const sitemapTbody = document.getElementById("spider-sitemap-tbody");
    sitemapTbody.innerHTML = (results.sitemap || []).map((page) => `
      <tr>
        <td title="${escapeHtml(page.url)}">${escapeHtml(truncateUrl(page.url))}</td>
        <td class="${statusClass(page.statusCode)}">${page.statusCode}</td>
        <td>${escapeHtml(page.title || "")}</td>
        <td>${page.depth}</td>
        <td>${page.links}</td>
      </tr>
    `).join("");

    // Forms
    const formsList = document.getElementById("spider-forms-list");
    formsList.innerHTML = (results.forms || []).map((form) => `
      <div class="finding-inline info">
        <strong>${form.method} ${escapeHtml(truncateUrl(form.action))}</strong>
        <br>Fields: ${form.fields.map((f) => f.name).join(", ")}
        <br><small>Found on: ${escapeHtml(truncateUrl(form.foundOn))}</small>
      </div>
    `).join("") || '<p class="empty-state">No forms found</p>';

    // Parameters
    const paramsList = document.getElementById("spider-params-list");
    const params = results.parameters || {};
    paramsList.innerHTML = Object.entries(params).map(([url, names]) => `
      <div class="finding-inline low">
        <strong>${escapeHtml(truncateUrl(url))}</strong>
        <br>Params: ${names.join(", ")}
      </div>
    `).join("") || '<p class="empty-state">No parameters found</p>';
  }

  // ══════════════════════════════════════════
  // WEBSOCKET
  // ══════════════════════════════════════════

  document.getElementById("ws-enabled").addEventListener("change", (e) => {
    send("ws-set-enabled", { value: e.target.checked });
  });

  document.getElementById("ws-clear").addEventListener("click", async () => {
    await send("ws-clear");
    refreshWebSocket();
  });

  document.getElementById("ws-analyze").addEventListener("click", async () => {
    const response = await send("ws-analyze");
    const el = document.getElementById("ws-analysis");
    el.style.display = "block";
    if (response.findings && response.findings.length > 0) {
      el.innerHTML = "<h3>Security Analysis</h3>" + response.findings.map((f) => `
        <div class="finding-inline ${f.severity}">
          <strong>${escapeHtml(f.title)}</strong>
          <br>${escapeHtml(f.description)}
          ${f.evidence ? `<br><small>${escapeHtml(f.evidence)}</small>` : ""}
        </div>
      `).join("");
    } else {
      el.innerHTML = '<p class="empty-state">No issues found in WebSocket traffic</p>';
    }
  });

  async function refreshWebSocket() {
    const connResp = await send("ws-get-connections");
    const connections = connResp.connections || [];
    document.getElementById("ws-connections-tbody").innerHTML = connections.map((c) => `
      <tr>
        <td>${c.id}</td>
        <td title="${escapeHtml(c.url)}">${escapeHtml(truncateUrl(c.url))}</td>
        <td>${c.status}</td>
        <td>${c.frameCount.sent}</td>
        <td>${c.frameCount.received}</td>
      </tr>
    `).join("");

    const frameResp = await send("ws-get-frames", { limit: 100 });
    const frames = frameResp.frames || [];
    document.getElementById("ws-frame-list").innerHTML = frames.map((f) => `
      <div class="frame-item ${f.direction}" data-id="${f.id}">
        <span class="frame-meta">${f.direction === "sent" ? "→" : "←"} #${f.id} | ${f.size}B | ${new Date(f.timestamp).toLocaleTimeString()}</span>
        <div>${escapeHtml((f.data || "").substring(0, 200))}</div>
      </div>
    `).join("") || '<p class="empty-state">No frames captured</p>';
  }

  setInterval(refreshWebSocket, 5000);

  // ══════════════════════════════════════════
  // SESSION ANALYSIS
  // ══════════════════════════════════════════

  document.getElementById("session-start-watch").addEventListener("click", async () => {
    const names = document.getElementById("session-cookie-names").value
      .split(",").map((s) => s.trim()).filter(Boolean);
    await send("session-start-watch", { cookieNames: names });
    document.getElementById("session-start-watch").style.display = "none";
    document.getElementById("session-stop-watch").style.display = "inline-block";
  });

  document.getElementById("session-stop-watch").addEventListener("click", async () => {
    await send("session-stop-watch");
    document.getElementById("session-start-watch").style.display = "inline-block";
    document.getElementById("session-stop-watch").style.display = "none";
  });

  document.getElementById("session-analyze").addEventListener("click", async () => {
    const response = await send("session-analyze");
    const el = document.getElementById("session-analysis");
    el.style.display = "block";

    if (response.error) {
      document.getElementById("session-analysis-content").innerHTML = `<p>${response.error}</p>`;
      return;
    }

    const r = response.result;
    let html = `
      <div class="finding-inline ${r.summary?.risk === 'critical' ? 'critical' : r.summary?.risk === 'high' ? 'high' : 'info'}">
        <strong>Risk: ${r.summary?.risk?.toUpperCase() || "UNKNOWN"}</strong>
        <br>${r.summary?.recommendation || ""}
      </div>
      <p><strong>Samples:</strong> ${r.samples} | <strong>Token:</strong> ${r.tokenName}</p>
      <p><strong>Encoding:</strong> ${r.charsetAnalysis?.encoding} | <strong>Length:</strong> ${r.charsetAnalysis?.length} | <strong>Unique chars:</strong> ${r.charsetAnalysis?.uniqueChars}</p>
      <p><strong>Entropy:</strong> avg ${r.entropy?.avg?.toFixed(2)} bits/char | total ${r.entropy?.totalBits?.toFixed(0)} bits | Rating: ${r.entropy?.recommendation}</p>
    `;

    if (r.patterns?.patterns?.length > 0) {
      html += "<h4>Detected Patterns</h4>";
      r.patterns.patterns.forEach((p) => {
        html += `<div class="finding-inline ${p.severity}">${escapeHtml(p.message)}<br><small>${escapeHtml(p.evidence || "")}</small></div>`;
      });
    }

    if (r.summary?.issues?.length > 0) {
      html += "<h4>Issues</h4><ul>";
      r.summary.issues.forEach((issue) => { html += `<li>${escapeHtml(issue)}</li>`; });
      html += "</ul>";
    }

    document.getElementById("session-analysis-content").innerHTML = html;
  });

  document.getElementById("session-clear").addEventListener("click", async () => {
    await send("session-clear");
    document.getElementById("session-sample-count").textContent = "0";
    document.getElementById("session-sample-list").innerHTML = "";
  });

  // Periodically update sample count
  setInterval(async () => {
    const resp = await send("session-get-samples");
    const samples = resp.samples || [];
    document.getElementById("session-sample-count").textContent = samples.length;
    document.getElementById("session-sample-list").innerHTML = samples.slice(-10).reverse().map((s) => `
      <div class="sample-item">${escapeHtml(s.name)}: ${escapeHtml(s.value.substring(0, 60))}...</div>
    `).join("");
  }, 4000);

  // ══════════════════════════════════════════
  // AUTH TESTER
  // ══════════════════════════════════════════

  document.getElementById("auth-detect").addEventListener("click", async () => {
    const url = document.getElementById("auth-url").value;
    if (!url) return;

    const response = await send("auth-detect-forms", { url });
    const forms = response.forms || [];
    const el = document.getElementById("auth-detected-forms");

    if (forms.length > 0) {
      el.style.display = "block";
      document.getElementById("auth-forms-list").innerHTML = forms.map((f, i) => `
        <div class="finding-inline info" style="cursor:pointer;" data-idx="${i}">
          <strong>${f.method} ${escapeHtml(truncateUrl(f.action))}</strong>
          <br>Username: ${f.usernameField} | Password: ${f.passwordField}
        </div>
      `).join("");

      // Click to populate
      document.querySelectorAll("#auth-forms-list .finding-inline").forEach((item) => {
        item.addEventListener("click", () => {
          const idx = parseInt(item.dataset.idx);
          const form = forms[idx];
          document.getElementById("auth-url").value = form.action;
          document.getElementById("auth-user-field").value = form.usernameField;
          document.getElementById("auth-pass-field").value = form.passwordField;
        });
      });
    } else {
      el.style.display = "block";
      document.getElementById("auth-forms-list").innerHTML = '<p>No login forms detected on this page</p>';
    }
  });

  document.getElementById("auth-start").addEventListener("click", async () => {
    const formAction = document.getElementById("auth-url").value;
    const userField = document.getElementById("auth-user-field").value || "username";
    const passField = document.getElementById("auth-pass-field").value || "password";
    const credsText = document.getElementById("auth-credentials").value;
    const delay = parseInt(document.getElementById("auth-delay").value) || 1000;
    const maxAttempts = parseInt(document.getElementById("auth-max").value) || 20;
    const detectLockout = document.getElementById("auth-lockout").checked;

    if (!formAction) return alert("Enter a login form URL");

    let credentials = null;
    if (credsText.trim()) {
      credentials = credsText.split("\n").filter((l) => l.includes(":")).map((l) => {
        const idx = l.indexOf(":");
        return { username: l.substring(0, idx), password: l.substring(idx + 1) };
      });
    }

    document.getElementById("auth-start").style.display = "none";
    document.getElementById("auth-abort").style.display = "inline-block";

    const response = await send("auth-test", {
      formConfig: {
        action: formAction,
        method: "POST",
        usernameField: userField,
        passwordField: passField,
        additionalFields: [],
      },
      credentials,
      options: { delayMs: delay, maxAttempts, detectLockout },
    });

    document.getElementById("auth-start").style.display = "inline-block";
    document.getElementById("auth-abort").style.display = "none";

    renderAuthResults(response.result || response);
  });

  document.getElementById("auth-abort").addEventListener("click", () => {
    send("auth-abort");
  });

  function renderAuthResults(result) {
    const el = document.getElementById("auth-results");
    el.style.display = "block";

    if (result.error) {
      document.getElementById("auth-results-content").innerHTML = `<p class="finding-inline high">${escapeHtml(result.error)}</p>`;
      return;
    }

    let html = "";

    if (result.lockoutDetected) {
      html += '<div class="finding-inline medium"><strong>Account lockout or rate limiting detected</strong></div>';
    }

    if (result.validCredentials && result.validCredentials.length > 0) {
      html += '<div class="finding-inline critical"><strong>Possible valid credentials found:</strong><br>';
      result.validCredentials.forEach((c) => {
        html += `${escapeHtml(c.username)}:${escapeHtml(c.password)}<br>`;
      });
      html += "</div>";
    }

    html += `<p>Tested: ${(result.results || []).length} combinations</p>`;

    (result.results || []).forEach((r) => {
      const cls = r.success ? "success" : "";
      html += `
        <div class="auth-result-item ${cls}">
          <strong>${escapeHtml(r.username)}:${escapeHtml(r.password)}</strong>
          → ${r.statusCode} | ${r.duration}ms
          ${r.indicators?.length ? `<br><small>${r.indicators.join("; ")}</small>` : ""}
        </div>
      `;
    });

    document.getElementById("auth-results-content").innerHTML = html;
  }

  // ══════════════════════════════════════════
  // BLIND SQLi (TIMING)
  // ══════════════════════════════════════════

  document.getElementById("timing-start").addEventListener("click", async () => {
    const url = document.getElementById("timing-url").value;
    const param = document.getElementById("timing-param").value;
    if (!url || !param) return alert("Enter URL and parameter name");

    const databases = [];
    if (document.getElementById("timing-mysql").checked) databases.push("mysql");
    if (document.getElementById("timing-mssql").checked) databases.push("mssql");
    if (document.getElementById("timing-postgres").checked) databases.push("postgres");
    if (document.getElementById("timing-oracle").checked) databases.push("oracle");
    if (document.getElementById("timing-sqlite").checked) databases.push("sqlite");

    document.getElementById("timing-start").style.display = "none";
    document.getElementById("timing-abort").style.display = "inline-block";

    const response = await send("timing-test-param", { url, param, options: { databases } });

    document.getElementById("timing-start").style.display = "inline-block";
    document.getElementById("timing-abort").style.display = "none";

    renderTimingResults(response.result || response);
  });

  document.getElementById("timing-test-all").addEventListener("click", async () => {
    const url = document.getElementById("timing-url").value;
    if (!url) return alert("Enter URL with parameters");

    const databases = [];
    if (document.getElementById("timing-mysql").checked) databases.push("mysql");
    if (document.getElementById("timing-mssql").checked) databases.push("mssql");
    if (document.getElementById("timing-postgres").checked) databases.push("postgres");

    document.getElementById("timing-start").style.display = "none";
    document.getElementById("timing-abort").style.display = "inline-block";

    const response = await send("timing-test-all", { url, options: { databases } });

    document.getElementById("timing-start").style.display = "inline-block";
    document.getElementById("timing-abort").style.display = "none";

    const el = document.getElementById("timing-results");
    el.style.display = "block";
    const r = response.result || response;

    let html = "";
    if (r.vulnerableParams && r.vulnerableParams.length > 0) {
      html += '<div class="finding-inline critical"><strong>Vulnerable Parameters:</strong><br>';
      r.vulnerableParams.forEach((p) => {
        html += `${p.name} (${p.database}) - Payload: ${escapeHtml(p.payload)}<br>`;
      });
      html += "</div>";
    } else {
      html += '<div class="finding-inline info">No time-based SQLi detected in tested parameters</div>';
    }

    document.getElementById("timing-results-content").innerHTML = html;
  });

  document.getElementById("timing-boolean").addEventListener("click", async () => {
    const url = document.getElementById("timing-url").value;
    const param = document.getElementById("timing-param").value;
    if (!url || !param) return alert("Enter URL and parameter name");

    const response = await send("timing-boolean", { url, param });
    const r = response.result || response;

    const el = document.getElementById("timing-results");
    el.style.display = "block";

    let html = "";
    if (r.vulnerable) {
      html += '<div class="finding-inline critical"><strong>Boolean-based blind SQLi likely!</strong></div>';
    }
    (r.tests || []).forEach((t) => {
      html += `<div class="finding-inline ${t.likelyVulnerable ? 'high' : 'info'}">
        True: "${escapeHtml(t.truePayload)}" → ${t.trueStatus} (${t.trueSize}B)
        | False: "${escapeHtml(t.falsePayload)}" → ${t.falseStatus} (${t.falseSize}B)
        | Diff: ${t.sizeDiff}B ${t.likelyVulnerable ? "⚠️" : ""}
      </div>`;
    });

    document.getElementById("timing-results-content").innerHTML = html;
  });

  document.getElementById("timing-abort").addEventListener("click", () => {
    send("timing-abort");
  });

  function renderTimingResults(result) {
    const el = document.getElementById("timing-results");
    el.style.display = "block";

    let html = "";
    if (result.vulnerable) {
      html += `<div class="finding-inline critical">
        <strong>TIME-BASED BLIND SQLi CONFIRMED</strong>
        <br>Parameter: ${result.parameter} | Database: ${result.confirmedDatabase}
      </div>`;
    } else {
      html += `<div class="finding-inline info">No time-based SQLi detected for parameter: ${result.parameter}</div>`;
    }

    if (result.baseline) {
      html += `<p>Baseline: avg ${Math.round(result.baseline.mean)}ms (σ ${Math.round(result.baseline.stddev)}ms)</p>`;
    }

    (result.tests || []).slice(0, 20).forEach((t) => {
      const cls = t.delayDetected ? (t.confirmed ? "critical" : "medium") : "info";
      html += `<div class="finding-inline ${cls}">
        [${t.database}] ${escapeHtml(t.payload.substring(0, 50))} → ${t.duration}ms (baseline: ${t.baseline}ms, +${t.deviation}ms)
        ${t.confirmed ? " ✓ CONFIRMED" : t.delayDetected ? " ⚠️ Delay detected" : ""}
      </div>`;
    });

    document.getElementById("timing-results-content").innerHTML = html;
  }

  // ══════════════════════════════════════════
  // PROFILES
  // ══════════════════════════════════════════

  document.getElementById("profiles-save").addEventListener("click", () => {
    document.getElementById("profiles-save-form").style.display = "block";
  });

  document.getElementById("profiles-cancel-save").addEventListener("click", () => {
    document.getElementById("profiles-save-form").style.display = "none";
  });

  document.getElementById("profiles-confirm-save").addEventListener("click", async () => {
    const name = document.getElementById("profiles-name").value.trim();
    const desc = document.getElementById("profiles-desc").value.trim();
    if (!name) return alert("Enter a profile name");

    await send("profiles-capture", { name, description: desc });
    document.getElementById("profiles-save-form").style.display = "none";
    document.getElementById("profiles-name").value = "";
    document.getElementById("profiles-desc").value = "";
    loadProfiles();
  });

  document.getElementById("profiles-export-all").addEventListener("click", async () => {
    const response = await send("profiles-export-all");
    if (response.data) {
      downloadData(response.data, "reticle-profiles.json", "application/json");
    }
  });

  document.getElementById("profiles-import").addEventListener("click", () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".json";
    input.addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const text = await file.text();
      const response = await send("profiles-import", { data: text });
      if (response.error) alert(response.error);
      else loadProfiles();
    });
    input.click();
  });

  async function loadProfiles() {
    const response = await send("profiles-get-all");
    const profiles = response.profiles || [];
    const el = document.getElementById("profiles-list");

    if (profiles.length === 0) {
      el.innerHTML = '<p class="empty-state">No saved profiles. Save your current engagement configuration for easy switching.</p>';
      return;
    }

    el.innerHTML = profiles.map((p) => `
      <div class="profile-card">
        <h4>${escapeHtml(p.name)}</h4>
        <div class="profile-meta">
          ${escapeHtml(p.description || "")}
          <br>Created: ${new Date(p.created).toLocaleDateString()} | Modified: ${new Date(p.modified).toLocaleDateString()}
          <br>Scope rules: ${p.config?.scopeRules?.length || 0} | Findings: ${p.findings?.length || 0}
        </div>
        <div class="profile-actions">
          <button class="btn btn-sm btn-primary" onclick="loadProfile('${p.id}')">Load</button>
          <button class="btn btn-sm" onclick="updateProfile('${p.id}')">Update</button>
          <button class="btn btn-sm" onclick="exportProfile('${p.id}')">Export</button>
          <button class="btn btn-sm btn-danger" onclick="deleteProfile('${p.id}')">Delete</button>
        </div>
      </div>
    `).join("");
  }

  // Global profile action functions
  window.loadProfile = async (id) => {
    if (!confirm("Load this profile? Current scope will be replaced.")) return;
    await send("profiles-load", { id, options: { restoreFindings: false } });
    alert("Profile loaded.");
  };

  window.updateProfile = async (id) => {
    await send("profiles-update", { id });
    loadProfiles();
  };

  window.exportProfile = async (id) => {
    const response = await send("profiles-export", { id });
    if (response.data) {
      downloadData(response.data, "reticle-profile.json", "application/json");
    }
  };

  window.deleteProfile = async (id) => {
    if (!confirm("Delete this profile?")) return;
    await send("profiles-remove", { id });
    loadProfiles();
  };

  loadProfiles();

  // ══════════════════════════════════════════
  // UTILITY
  // ══════════════════════════════════════════

  function downloadData(content, filename, mimeType) {
    // Delegate to background script for reliable downloads API access
    send("download-data", { content, filename, mimeType });
  }

}); // End DOMContentLoaded
