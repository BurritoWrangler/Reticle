/**
 * Reticle - Popup Controller
 * Manages the popup UI state and interactions.
 */

document.addEventListener("DOMContentLoaded", async () => {
  // ── Element References ──
  const armToggle = document.getElementById("arm-toggle");
  const armStatus = document.getElementById("arm-status");
  const statusIndicator = document.getElementById("status-indicator");
  const statusMessage = document.getElementById("status-message");
  const scopeEnabled = document.getElementById("scope-enabled");
  const passiveEnabled = document.getElementById("passive-enabled");
  const activeEnabled = document.getElementById("active-enabled");
  const activeWarning = document.getElementById("active-warning");

  // Tabs
  const tabs = document.querySelectorAll(".tab");
  const tabContents = document.querySelectorAll(".tab-content");

  // Scope
  const addCurrentDomainBtn = document.getElementById("add-current-domain");
  const ruleType = document.getElementById("rule-type");
  const ruleValue = document.getElementById("rule-value");
  const ruleInclude = document.getElementById("rule-include");
  const addRuleBtn = document.getElementById("add-rule");
  const rulesList = document.getElementById("rules-list");

  // Findings
  const findingsSummary = document.getElementById("findings-summary");
  const findingsList = document.getElementById("findings-list");
  const clearFindingsBtn = document.getElementById("clear-findings");
  const exportJsonBtn = document.getElementById("export-json");
  const exportCsvBtn = document.getElementById("export-csv");

  // Actions
  const reanalyzeBtn = document.getElementById("action-reanalyze");
  const enumerateBtn = document.getElementById("action-enumerate");
  const scanBtn = document.getElementById("action-scan");
  const abortBtn = document.getElementById("action-abort");

  // Options
  const openOptionsBtn = document.getElementById("open-options");

  // ── Tab Switching ──
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((t) => t.classList.remove("active"));
      tabContents.forEach((tc) => tc.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(`tab-${tab.dataset.tab}`).classList.add("active");
    });
  });

  // ── Communication Helper ──
  function send(type, data = {}) {
    return browser.runtime.sendMessage({ type, ...data });
  }

  // ── Get current tab URL ──
  async function getCurrentTabUrl() {
    const tabs = await browser.tabs.query({ active: true, currentWindow: true });
    return tabs[0] ? tabs[0].url : "";
  }

  // ── Load State ──
  async function loadState() {
    const state = await send("get-state");

    armToggle.checked = state.armed;
    armStatus.textContent = state.armed ? "ARMED" : "DISARMED";
    armStatus.style.color = state.armed ? "#e94560" : "#a0a0a0";

    scopeEnabled.checked = state.scopeEnabled;
    passiveEnabled.checked = state.passiveEnabled;
    activeEnabled.checked = state.activeEnabled;
    activeWarning.style.display = state.activeEnabled ? "block" : "none";

    // Auto-scan state
    if (state.autoScanEnabled !== undefined) {
      autoscanToggle.checked = state.autoScanEnabled;
    }

    updateStatusBar(state);
    updateFindingsSummary(state.findings);
    loadRules();
    loadFindings();
  }

  function updateStatusBar(state) {
    if (!state.armed) {
      statusIndicator.className = "status-indicator";
      statusMessage.textContent = "Disarmed - Not monitoring";
    } else if (state.activeRunning) {
      statusIndicator.className = "status-indicator scanning";
      statusMessage.textContent = "Active scan in progress...";
    } else {
      statusIndicator.className = "status-indicator active";
      statusMessage.textContent = state.scopeEnabled
        ? "Armed - Monitoring in-scope traffic"
        : "Armed - Scope not configured";
    }
  }

  // ── Master Arm Toggle ──
  armToggle.addEventListener("change", async () => {
    const result = await send("set-armed", { value: armToggle.checked });
    armStatus.textContent = result.armed ? "ARMED" : "DISARMED";
    armStatus.style.color = result.armed ? "#e94560" : "#a0a0a0";
    loadState();
  });

  // ── Scope Controls ──
  scopeEnabled.addEventListener("change", () => {
    send("scope-set-enabled", { value: scopeEnabled.checked });
  });

  addCurrentDomainBtn.addEventListener("click", async () => {
    const url = await getCurrentTabUrl();
    if (url) {
      await send("scope-add-current", { url });
      // Auto-enable scope if adding first rule
      if (!scopeEnabled.checked) {
        scopeEnabled.checked = true;
        await send("scope-set-enabled", { value: true });
      }
      loadRules();
    }
  });

  addRuleBtn.addEventListener("click", async () => {
    const value = ruleValue.value.trim();
    if (!value) return;
    await send("scope-add-rule", {
      ruleType: ruleType.value,
      value: value,
      include: ruleInclude.value === "true",
    });
    ruleValue.value = "";
    loadRules();
  });

  async function loadRules() {
    const response = await send("scope-get-rules");
    const rules = response.rules || [];

    if (rules.length === 0) {
      rulesList.innerHTML = '<p class="empty-state">No scope rules defined</p>';
      return;
    }

    rulesList.innerHTML = rules
      .map(
        (rule) => `
      <div class="rule-item">
        <div class="rule-info">
          <span class="rule-badge ${rule.include ? "include" : "exclude"}">
            ${rule.include ? "✓" : "✗"}
          </span>
          <span>${rule.type}: ${rule.value}</span>
        </div>
        <button class="rule-delete" data-id="${rule.id}">×</button>
      </div>
    `
      )
      .join("");

    // Attach delete handlers
    rulesList.querySelectorAll(".rule-delete").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await send("scope-remove-rule", { id: btn.dataset.id });
        loadRules();
      });
    });
  }

  // ── Module Controls ──
  passiveEnabled.addEventListener("change", () => {
    send("passive-set-enabled", { value: passiveEnabled.checked });
  });

  activeEnabled.addEventListener("change", () => {
    send("active-set-enabled", { value: activeEnabled.checked });
    activeWarning.style.display = activeEnabled.checked ? "block" : "none";
  });

  // ── Findings ──
  function updateFindingsSummary(summary) {
    const badges = findingsSummary.querySelectorAll(".severity-badge");
    badges[0].textContent = summary.critical || 0;
    badges[1].textContent = summary.high || 0;
    badges[2].textContent = summary.medium || 0;
    badges[3].textContent = summary.low || 0;
    badges[4].textContent = summary.info || 0;
  }

  async function loadFindings() {
    const response = await send("findings-get-all");
    const findings = response.findings || [];

    if (findings.length === 0) {
      findingsList.innerHTML = '<p class="empty-state">No findings yet</p>';
      return;
    }

    // Show most recent first, limit to 20
    const recent = findings.slice(-20).reverse();
    findingsList.innerHTML = recent
      .map(
        (f) => `
      <div class="finding-item ${f.severity}">
        <div class="finding-title">${escapeHtml(f.title)}</div>
        <div class="finding-url">${escapeHtml(f.url)}</div>
        <div class="finding-meta">
          <span>${f.category}</span>
          <span>${f.module}</span>
        </div>
      </div>
    `
      )
      .join("");
  }

  clearFindingsBtn.addEventListener("click", async () => {
    const confirmed = await modalConfirm("Clear all findings? This cannot be undone.");
    if (confirmed) {
      await send("findings-clear");
      loadState();
    }
  });

  exportJsonBtn.addEventListener("click", async () => {
    const response = await send("findings-export-json");
    downloadFile(response.data, "reticle-findings.json", "application/json");
  });

  exportCsvBtn.addEventListener("click", async () => {
    const response = await send("findings-export-csv");
    downloadFile(response.data, "reticle-findings.csv", "text/csv");
  });

  document.getElementById("open-findings-panel").addEventListener("click", () => {
    browser.tabs.create({ url: browser.runtime.getURL("panel/findings.html") });
    window.close();
  });

  // ── Actions ──
  reanalyzeBtn.addEventListener("click", async () => {
    const tabs = await browser.tabs.query({ active: true, currentWindow: true });
    if (tabs[0]) {
      browser.tabs.sendMessage(tabs[0].id, { type: "reanalyze-page" });
      statusMessage.textContent = "Re-analyzing page...";
      setTimeout(loadState, 1500);
    }
  });

  enumerateBtn.addEventListener("click", async () => {
    const url = await getCurrentTabUrl();
    if (!url) return;
    statusMessage.textContent = "Enumerating directories...";
    statusIndicator.className = "status-indicator scanning";
    const result = await send("active-enumerate", { url });
    if (result.error) {
      await modalAlert(result.error);
    }
    loadState();
  });

  scanBtn.addEventListener("click", async () => {
    const url = await getCurrentTabUrl();
    if (!url) return;

    const confirmed = await modalConfirm(`Start full scan on:\n${url}\n\nThis will send active probes and run in the background. Continue?`);
    if (!confirmed) return;

    const result = await send("active-run-scan", { url });
    if (result.error) {
      await modalAlert(result.error);
      return;
    }

    // Scan started in background - show status and close popup is safe
    scanBtn.style.display = "none";
    abortBtn.style.display = "block";
    statusMessage.textContent = "Scan running in background...";
    statusIndicator.className = "status-indicator scanning";

    // Poll for completion
    pollScanStatus();
  });

  let scanPollTimer = null;

  function pollScanStatus() {
    if (scanPollTimer) clearInterval(scanPollTimer);
    scanPollTimer = setInterval(async () => {
      const status = await send("active-scan-status");
      if (!status.running) {
        clearInterval(scanPollTimer);
        scanPollTimer = null;
        scanBtn.style.display = "block";
        abortBtn.style.display = "none";

        if (status.result) {
          if (status.result.error) {
            statusMessage.textContent = `Scan error: ${status.result.error}`;
          } else {
            statusMessage.textContent = `Scan complete: ${status.result.findings.length} findings in ${Math.round(status.result.duration / 1000)}s`;
          }
        }
        loadState();
      } else {
        const elapsed = Math.round(status.elapsed / 1000);
        statusMessage.textContent = `Scan running (${elapsed}s)...`;
      }
    }, 2000);
  }

  // Check if a scan is already running on popup open
  (async () => {
    const status = await send("active-scan-status");
    if (status.running) {
      scanBtn.style.display = "none";
      abortBtn.style.display = "block";
      statusMessage.textContent = "Scan running in background...";
      statusIndicator.className = "status-indicator scanning";
      pollScanStatus();
    }
  })();

  abortBtn.addEventListener("click", async () => {
    await send("active-abort");
    abortBtn.style.display = "none";
    scanBtn.style.display = "block";
    loadState();
  });

  // ── Auto-Scan Toggle ──
  const autoscanToggle = document.getElementById("autoscan-enabled");
  const autoscanStatusEl = document.getElementById("autoscan-status");

  autoscanToggle.addEventListener("change", () => {
    send("autoscan-set-enabled", { value: autoscanToggle.checked });
  });

  // Update auto-scan status display
  setInterval(async () => {
    const status = await send("autoscan-get-status");
    if (status && autoscanStatusEl) {
      autoscanStatusEl.textContent = status.enabled
        ? `Queue: ${status.queueLength} | Scanned: ${status.scannedCount} URLs`
        : "";
      autoscanToggle.checked = status.enabled;
    }
  }, 3000);

  // ── Generate Report ──
  document.getElementById("action-report").addEventListener("click", async () => {
    const url = await getCurrentTabUrl();
    const result = await send("report-download-filtered", {
      metadata: {
        target: url ? new URL(url).origin : "N/A",
        date: new Date().toISOString().split("T")[0],
        assessor: "Reticle Operator",
        scope: ScopeManager ? "As defined in Reticle scope configuration" : "N/A",
      },
      filename: "reticle-report.html",
    });
    if (result) {
      await modalAlert(`Report generated.\n${result.reported} actionable findings included (${result.total} total, ${result.total - result.reported} filtered as noise/FP).`);
    }
  });

  // ── Options ──
  openOptionsBtn.addEventListener("click", (e) => {
    e.preventDefault();
    browser.runtime.openOptionsPage();
  });

  // ── Tools Panel ──
  document.getElementById("open-tools").addEventListener("click", (e) => {
    e.preventDefault();
    send("open-tools-panel");
    window.close();
  });

  // ── Utilities ──
  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  function downloadFile(content, filename, mimeType) {
    // Delegate download to background script which has reliable downloads API access
    send("download-data", { content, filename, mimeType });
  }

  // ── Custom Modal (replaces native confirm/alert) ──
  const modalOverlay = document.getElementById("modal-overlay");
  const modalBody = document.getElementById("modal-body");
  const modalActions = document.getElementById("modal-actions");

  function showModal(message, buttons) {
    return new Promise((resolve) => {
      modalBody.textContent = message;
      modalActions.innerHTML = "";

      buttons.forEach((btn) => {
        const el = document.createElement("button");
        el.className = `btn ${btn.className || ""}`;
        el.textContent = btn.label;
        el.addEventListener("click", () => {
          modalOverlay.classList.remove("visible");
          resolve(btn.value);
        });
        modalActions.appendChild(el);
      });

      // Close on overlay click (treat as cancel/dismiss)
      const overlayClick = (e) => {
        if (e.target === modalOverlay) {
          modalOverlay.classList.remove("visible");
          modalOverlay.removeEventListener("click", overlayClick);
          resolve(buttons[0].value); // resolve with first button's value (cancel)
        }
      };
      modalOverlay.addEventListener("click", overlayClick);

      modalOverlay.classList.add("visible");
    });
  }

  function modalConfirm(message) {
    return showModal(message, [
      { label: "Cancel", value: false, className: "" },
      { label: "Confirm", value: true, className: "btn-primary" },
    ]);
  }

  function modalAlert(message) {
    return showModal(message, [
      { label: "OK", value: true, className: "btn-primary" },
    ]);
  }

  // ── Initial Load ──
  // Retry loadState if background isn't ready yet (race condition on startup)
  async function initLoad() {
    try {
      await loadState();
    } catch (e) {
      // Background script not ready — retry after a short delay
      setTimeout(async () => {
        try { await loadState(); } catch (e2) {}
      }, 500);
    }
  }
  initLoad();

  // ── Keyboard Shortcuts ──
  Shortcuts.init(async (action) => {
    switch (action) {
      case "toggle-arm":
        armToggle.checked = !armToggle.checked;
        armToggle.dispatchEvent(new Event("change"));
        break;
      case "add-scope-current": {
        const url = await getCurrentTabUrl();
        if (url) {
          await send("scope-add-current", { url });
          if (!scopeEnabled.checked) {
            scopeEnabled.checked = true;
            await send("scope-set-enabled", { value: true });
          }
          loadRules();
        }
        break;
      }
      case "full-scan":
        scanBtn.click();
        break;
      case "open-tools":
        send("open-tools-panel");
        window.close();
        break;
      case "reanalyze":
        reanalyzeBtn.click();
        break;
      case "export-findings":
        exportJsonBtn.click();
        break;
      case "abort-scan":
        abortBtn.click();
        break;
      case "open-findings":
        document.getElementById("open-findings-panel").click();
        break;
      case "toggle-passive":
        passiveEnabled.checked = !passiveEnabled.checked;
        passiveEnabled.dispatchEvent(new Event("change"));
        break;
    }
  });
});
