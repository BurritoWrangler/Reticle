/**
 * Reticle - Background Script
 * Central coordinator: manages state, intercepts requests, routes messages.
 * Integrates all modules: scope, passive, active, logger, repeater,
 * spider, intruder, session, auth, timing, websocket, profiles, diff.
 */

(() => {
  // ── State ──
  let state = {
    armed: false,
    activeTabId: null,
    scan: {
      running: false,
      url: null,
      startTime: null,
      result: null,
    },
  };

  // ── Initialization ──
  async function init() {
    await ScopeManager.loadScope();
    await FindingsManager.load();
    console.log("[Reticle] Initialized. Waiting for operator to arm.");
  }

  init();

  // ── Request Interception: Logger + Passive Analysis + Session Collection ──

  // onBeforeRequest: capture request bodies for logger
  browser.webRequest.onBeforeRequest.addListener(
    (details) => {
      if (!state.armed) return;
      if (!ScopeManager.isInScope(details.url)) return;
      RequestLogger.onBeforeRequest(details);
    },
    { urls: ["<all_urls>"] },
    ["requestBody"]
  );

  // onSendHeaders: capture request headers for logger
  browser.webRequest.onSendHeaders.addListener(
    (details) => {
      if (!state.armed) return;
      if (!ScopeManager.isInScope(details.url)) return;
      RequestLogger.onSendHeaders(details);
    },
    { urls: ["<all_urls>"] },
    ["requestHeaders"]
  );

  // onCompleted: passive analysis + logger finalization + session token collection
  browser.webRequest.onCompleted.addListener(
    (details) => {
      if (!state.armed) return;
      if (!ScopeManager.isInScope(details.url)) return;

      // Logger
      RequestLogger.onCompleted(details);

      // Passive header analysis - filter through FP filter
      const findings = PassiveRecon.analyzeHeaders(details);
      findings.forEach((f) => {
        const evaluation = FalsePositiveFilter.evaluate(f);
        if (!evaluation.suppressed) {
          f.confidence = evaluation.confidence;
          FindingsManager.add(f);
        }
      });

      // Session token collection
      if (SessionAnalyzer.isWatching() && details.responseHeaders) {
        SessionAnalyzer.collectFromHeaders(details.responseHeaders, details.url);
      }

      // Feed into auto-scan for parameter discovery
      if (AutoScan.isEnabled()) {
        AutoScan.onRequestObserved(details);
      }
    },
    { urls: ["<all_urls>"] },
    ["responseHeaders"]
  );

  // onErrorOccurred: log failed requests
  browser.webRequest.onErrorOccurred.addListener(
    (details) => {
      if (!state.armed) return;
      if (!ScopeManager.isInScope(details.url)) return;
      RequestLogger.onError(details);
    },
    { urls: ["<all_urls>"] }
  );

  // ── Auto-Scan: Trigger on page navigation ──
  browser.webNavigation.onCompleted.addListener((details) => {
    if (!state.armed) return;
    if (details.frameId !== 0) return; // Only main frame
    if (!ScopeManager.isInScope(details.url)) return;
    if (!AutoScan.isEnabled()) return;

    // Request page data from content script to feed into auto-scan
    browser.tabs.sendMessage(details.tabId, { type: "get-page-data" })
      .then((pageData) => {
        if (pageData) {
          AutoScan.onPageLoad(pageData);
        }
      })
      .catch(() => {
        // Content script may not be ready yet - feed basic URL info
        AutoScan.onPageLoad({ url: details.url, forms: [], scripts: { external: [] } });
      });
  });

  // ── Badge Update ──
  function updateBadge() {
    const summary = FindingsManager.getSummary();
    const count = summary.total;
    const text = count > 0 ? count.toString() : "";
    const color = summary.critical > 0 ? "#e94560" :
                  summary.high > 0 ? "#ff6b35" :
                  summary.medium > 0 ? "#ffc107" :
                  "#4caf50";

    browser.browserAction.setBadgeText({ text });
    browser.browserAction.setBadgeBackgroundColor({ color });
  }

  setInterval(updateBadge, 3000);

  // ── Message Router ──
  browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
    const handler = messageHandlers[message.type];
    if (handler) {
      const result = handler(message, sender);
      if (result instanceof Promise) {
        result.then(sendResponse).catch((e) => sendResponse({ error: e.message }));
      } else {
        sendResponse(result);
      }
      return true; // Always indicate async response for Firefox compatibility
    }
    return false;
  });

  const messageHandlers = {
    // ═══════════════════════════════
    // STATE
    // ═══════════════════════════════
    "get-state": () => ({
      armed: state.armed,
      scopeEnabled: ScopeManager.isEnabled(),
      scopeRules: ScopeManager.getRules(),
      passiveEnabled: PassiveRecon.isEnabled(),
      activeEnabled: ActiveTesting.isEnabled(),
      activeRunning: ActiveTesting.isRunning(),
      autoScanEnabled: AutoScan.isEnabled(),
      autoScanStatus: AutoScan.getStatus(),
      findings: FindingsManager.getSummary(),
    }),

    "set-armed": (msg) => {
      state.armed = msg.value;
      if (!state.armed) {
        ActiveTesting.abort();
        Spider.abort();
        Intruder.abort();
        BlindSQLi.abort();
      }
      return { armed: state.armed };
    },

    // ═══════════════════════════════
    // SCOPE
    // ═══════════════════════════════
    "scope-set-enabled": (msg) => {
      ScopeManager.setEnabled(msg.value);
      return { enabled: msg.value };
    },

    "scope-add-rule": (msg) => {
      const rule = ScopeManager.addRule(msg.ruleType, msg.value, msg.include);
      return { rule };
    },

    "scope-remove-rule": (msg) => {
      ScopeManager.removeRule(msg.id);
      return { success: true };
    },

    "scope-clear": () => {
      ScopeManager.clearRules();
      return { success: true };
    },

    "scope-add-current": (msg) => {
      const rule = ScopeManager.addCurrentDomain(msg.url);
      return { rule };
    },

    "scope-check": (msg) => {
      return { inScope: ScopeManager.isInScope(msg.url) };
    },

    "scope-get-rules": () => {
      return { rules: ScopeManager.getRules() };
    },

    // ═══════════════════════════════
    // PASSIVE
    // ═══════════════════════════════
    "passive-set-enabled": (msg) => {
      PassiveRecon.setEnabled(msg.value);
      return { enabled: msg.value };
    },

    "passive-reset": () => {
      PassiveRecon.reset();
      return { success: true };
    },

    // ═══════════════════════════════
    // ACTIVE TESTING
    // ═══════════════════════════════
    "active-set-enabled": (msg) => {
      ActiveTesting.setEnabled(msg.value);
      return { enabled: msg.value };
    },

    "active-run-scan": (msg) => {
      if (!state.armed) return { error: "Reticle is not armed" };
      if (!ScopeManager.isInScope(msg.url)) return { error: "Target URL is out of scope" };
      if (state.scan.running) return { error: "A scan is already running" };

      // Fire-and-forget: start scan in background, return immediately
      state.scan.running = true;
      state.scan.url = msg.url;
      state.scan.startTime = Date.now();
      state.scan.result = null;

      ActiveTesting.runScan(msg.url, msg.options || {}).then((results) => {
        results.findings.forEach((f) => FindingsManager.add(f));
        state.scan.running = false;
        state.scan.result = results;
        // Notify via notification
        browser.notifications.create({
          type: "basic",
          title: "Reticle: Scan Complete",
          message: `${results.findings.length} findings in ${Math.round(results.duration / 1000)}s`,
        });
      }).catch((err) => {
        state.scan.running = false;
        state.scan.result = { error: err.message, findings: [] };
      });

      return { started: true, url: msg.url };
    },

    "active-scan-status": () => {
      return {
        running: state.scan.running,
        url: state.scan.url,
        startTime: state.scan.startTime,
        elapsed: state.scan.startTime ? Date.now() - state.scan.startTime : 0,
        result: state.scan.result,
      };
    },

    "active-abort": () => {
      ActiveTesting.abort();
      return { success: true };
    },

    "active-enumerate": async (msg) => {
      if (!state.armed) return { error: "Reticle is not armed" };
      if (!ScopeManager.isInScope(msg.url)) return { error: "Target URL is out of scope" };
      const url = new URL(msg.url);
      const findings = await ActiveTesting.enumerateDirectories(url.origin);
      findings.forEach((f) => FindingsManager.add(f));
      return { findings };
    },

    // ═══════════════════════════════
    // FINDINGS
    // ═══════════════════════════════
    "findings-get-all": () => {
      return { findings: FindingsManager.getAll() };
    },

    "findings-get-summary": () => {
      return { summary: FindingsManager.getSummary() };
    },

    "findings-clear": () => {
      FindingsManager.clear();
      updateBadge();
      return { success: true };
    },

    "findings-remove": (msg) => {
      FindingsManager.remove(msg.id);
      updateBadge();
      return { success: true };
    },

    "findings-update-status": (msg) => {
      FindingsManager.updateStatus(msg.id, msg.status);
      return { success: true };
    },

    "findings-export-json": () => {
      return { data: FindingsManager.exportJSON() };
    },

    "findings-export-csv": () => {
      return { data: FindingsManager.exportCSV() };
    },

    "download-data": (msg) => {
      const blob = new Blob([msg.content], { type: msg.mimeType || "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      browser.downloads.download({
        url,
        filename: msg.filename || "reticle-export.txt",
        saveAs: true,
      }).then(() => {
        // Revoke after a delay to ensure download starts
        setTimeout(() => URL.revokeObjectURL(url), 10000);
      }).catch((err) => {
        console.error("[Reticle] Download failed:", err);
        URL.revokeObjectURL(url);
      });
      return { success: true };
    },

    // ═══════════════════════════════
    // CONTENT SCRIPT PAGE ANALYSIS
    // ═══════════════════════════════
    "page-analysis": (msg, sender) => {
      if (!state.armed) return { processed: false };
      if (!ScopeManager.isInScope(msg.data.url)) return { processed: false };

      // Passive content analysis with FP filtering
      const findings = PassiveRecon.analyzePageContent(msg.data);
      findings.forEach((f) => {
        const evaluation = FalsePositiveFilter.evaluate(f);
        if (!evaluation.suppressed) {
          f.confidence = evaluation.confidence;
          FindingsManager.add(f);
        }
      });

      // Feed into auto-scan for active testing
      if (AutoScan.isEnabled()) {
        AutoScan.onPageLoad(msg.data);
      }

      return { processed: true, findingsCount: findings.length };
    },

    // ═══════════════════════════════
    // REQUEST LOGGER
    // ═══════════════════════════════
    "logger-get-entries": (msg) => {
      return { entries: RequestLogger.getEntries(msg.filter || {}) };
    },

    "logger-get-entry": (msg) => {
      return { entry: RequestLogger.getEntry(msg.id) };
    },

    "logger-get-stats": () => {
      return RequestLogger.getStats();
    },

    "logger-clear": () => {
      RequestLogger.clear();
      return { success: true };
    },

    "logger-set-enabled": (msg) => {
      RequestLogger.setEnabled(msg.value);
      return { enabled: msg.value };
    },

    "logger-export-har": () => {
      return { data: RequestLogger.exportHAR() };
    },

    // ═══════════════════════════════
    // REPEATER
    // ═══════════════════════════════
    "repeater-send": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await Repeater.send(msg.request, msg.options || {});
      return { result };
    },

    "repeater-get-history": () => {
      return { history: Repeater.getHistory() };
    },

    "repeater-clear-history": () => {
      Repeater.clearHistory();
      return { success: true };
    },

    // ═══════════════════════════════
    // SPIDER / CRAWLER
    // ═══════════════════════════════
    "spider-crawl": async (msg) => {
      if (!state.armed) return { error: "Reticle is not armed" };
      if (!ScopeManager.isInScope(msg.url)) return { error: "Start URL is out of scope" };
      const results = await Spider.crawl(msg.url, msg.config || {});
      return { results };
    },

    "spider-abort": () => {
      Spider.abort();
      return { success: true };
    },

    "spider-get-results": () => {
      return { results: Spider.getResults() };
    },

    // ═══════════════════════════════
    // INTRUDER / FUZZER
    // ═══════════════════════════════
    "intruder-run": async (msg) => {
      if (!state.armed) return { error: "Reticle is not armed" };
      const result = await Intruder.run(msg.config);
      // Add anomalous results as findings
      const anomalous = result.results.filter((r) => r.anomalies && r.anomalies.length > 0);
      anomalous.forEach((r) => {
        r.anomalies.forEach((a) => {
          FindingsManager.add({
            severity: a.severity || "medium",
            category: "Intruder",
            title: a.message,
            description: `Payload: ${(r.payloads || []).join(", ")}`,
            url: r.request?.url || msg.config?.baseRequest?.url || "",
            evidence: a.message,
            module: "intruder",
          });
        });
      });
      return { results: result.results };
    },

    "intruder-abort": () => {
      Intruder.abort();
      return { success: true };
    },

    "intruder-clear": () => {
      Intruder.clearResults();
      return { success: true };
    },

    "intruder-get-wordlist": (msg) => {
      return { wordlist: Intruder.getWordlist(msg.name) };
    },

    "intruder-get-wordlists": () => {
      return { wordlists: Intruder.getBuiltinWordlists() };
    },

    // ═══════════════════════════════
    // SESSION TOKEN ANALYSIS
    // ═══════════════════════════════
    "session-start-watch": (msg) => {
      SessionAnalyzer.startWatching({ cookieNames: msg.cookieNames || [] });
      return { success: true };
    },

    "session-stop-watch": () => {
      SessionAnalyzer.stopWatching();
      return { success: true };
    },

    "session-analyze": (msg) => {
      const result = SessionAnalyzer.analyze(msg.tokenName || null);
      return { result };
    },

    "session-get-samples": () => {
      return { samples: SessionAnalyzer.getSamples() };
    },

    "session-clear": () => {
      SessionAnalyzer.clearSamples();
      return { success: true };
    },

    "session-get-token-names": () => {
      return { names: SessionAnalyzer.getTokenNames() };
    },

    // ═══════════════════════════════
    // AUTHENTICATION TESTING
    // ═══════════════════════════════
    "auth-detect-forms": async (msg) => {
      if (!state.armed) return { forms: [] };
      // Fetch the page and extract forms for detection
      try {
        const response = await fetch(msg.url, { credentials: "include" });
        const html = await response.text();
        // Simple form extraction for auth detection
        const forms = [];
        const formRegex = /<form[^>]*>([\s\S]*?)<\/form>/gi;
        let match;
        while ((match = formRegex.exec(html)) !== null) {
          const formTag = match[0];
          const formContent = match[1];
          const actionMatch = formTag.match(/action=["']([^"']*)["']/i);
          const methodMatch = formTag.match(/method=["']([^"']*)["']/i);
          const fields = [];
          const inputRegex = /<(?:input|textarea|select)[^>]*>/gi;
          let inputMatch;
          while ((inputMatch = inputRegex.exec(formContent)) !== null) {
            const tag = inputMatch[0];
            const nameMatch = tag.match(/name=["']([^"']*)["']/i);
            const typeMatch = tag.match(/type=["']([^"']*)["']/i);
            const valueMatch = tag.match(/value=["']([^"']*)["']/i);
            if (nameMatch) {
              fields.push({
                name: nameMatch[1],
                type: typeMatch ? typeMatch[1] : "text",
                value: valueMatch ? valueMatch[1] : "",
              });
            }
          }
          forms.push({
            action: actionMatch ? new URL(actionMatch[1] || msg.url, msg.url).href : msg.url,
            method: methodMatch ? methodMatch[1].toUpperCase() : "POST",
            fields,
          });
        }
        const detected = AuthTester.detectLoginForms({ url: msg.url, forms });
        return { forms: detected };
      } catch (e) {
        return { forms: [], error: e.message };
      }
    },

    "auth-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await AuthTester.testCredentials(
        msg.formConfig,
        msg.credentials || null,
        msg.options || {}
      );
      // Add valid credential findings
      if (result.validCredentials && result.validCredentials.length > 0) {
        result.validCredentials.forEach((c) => {
          FindingsManager.add({
            severity: "critical",
            category: "Authentication",
            title: `Possible valid credentials: ${c.username}`,
            description: `Login form at ${msg.formConfig.action} accepted credentials.`,
            url: msg.formConfig.action,
            evidence: `Username: ${c.username}, Password: ${c.password}`,
            module: "auth-tester",
          });
        });
      }
      return { result };
    },

    "auth-abort": () => {
      AuthTester.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // BLIND SQLi (TIMING)
    // ═══════════════════════════════
    "timing-test-param": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await BlindSQLi.testParameter(msg.url, msg.param, msg.options || {});
      if (result.vulnerable) {
        FindingsManager.add({
          severity: "critical",
          category: "SQL Injection (Blind/Time-Based)",
          title: `Time-based blind SQLi in parameter: ${result.parameter}`,
          description: `Confirmed time-based SQL injection. Database: ${result.confirmedDatabase}`,
          url: msg.url,
          evidence: `Parameter: ${result.parameter}\nDatabase: ${result.confirmedDatabase}\nPayload: ${result.tests.find((t) => t.confirmed)?.payload || ""}`,
          module: "blind-sqli",
        });
      }
      return { result };
    },

    "timing-test-all": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await BlindSQLi.testAllParameters(msg.url, msg.options || {});
      result.vulnerableParams.forEach((p) => {
        FindingsManager.add({
          severity: "critical",
          category: "SQL Injection (Blind/Time-Based)",
          title: `Time-based blind SQLi in parameter: ${p.name}`,
          description: `Database: ${p.database}`,
          url: msg.url,
          evidence: `Payload: ${p.payload}`,
          module: "blind-sqli",
        });
      });
      return { result };
    },

    "timing-boolean": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await BlindSQLi.testBooleanBlind(msg.url, msg.param, {});
      if (result.vulnerable) {
        FindingsManager.add({
          severity: "high",
          category: "SQL Injection (Boolean-Based Blind)",
          title: `Boolean-based blind SQLi in parameter: ${result.parameter}`,
          description: "Responses differ significantly based on true/false SQL conditions.",
          url: msg.url,
          evidence: `Parameter: ${result.parameter}`,
          module: "blind-sqli",
        });
      }
      return { result };
    },

    "timing-abort": () => {
      BlindSQLi.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // WEBSOCKET INSPECTOR
    // ═══════════════════════════════
    "ws-set-enabled": (msg) => {
      WebSocketInspector.setEnabled(msg.value);
      return { enabled: msg.value };
    },

    "ws-register-connection": (msg) => {
      const id = WebSocketInspector.registerConnection(msg.data);
      return { connectionId: id };
    },

    "ws-update-connection": (msg) => {
      WebSocketInspector.updateConnection(msg.connectionId, msg.update);
      return { success: true };
    },

    "ws-log-frame": (msg) => {
      WebSocketInspector.logFrame(msg.data);
      return { success: true };
    },

    "ws-get-connections": (msg) => {
      return { connections: WebSocketInspector.getConnections(msg.filter || {}) };
    },

    "ws-get-frames": (msg) => {
      return { frames: WebSocketInspector.getFrames(msg.connectionId || null, msg.filter || { limit: msg.limit || 100 }) };
    },

    "ws-clear": () => {
      WebSocketInspector.clear();
      return { success: true };
    },

    "ws-analyze": () => {
      const findings = WebSocketInspector.analyzeTraffic();
      findings.forEach((f) => {
        FindingsManager.add({ ...f, module: "websocket", url: "" });
      });
      return { findings };
    },

    "ws-get-stats": () => {
      return { stats: WebSocketInspector.getStats() };
    },

    // ═══════════════════════════════
    // ENGAGEMENT PROFILES
    // ═══════════════════════════════
    "profiles-get-all": async () => {
      const profiles = await Profiles.getAll();
      return { profiles };
    },

    "profiles-capture": async (msg) => {
      const profile = await Profiles.capture(msg.name, msg.description || "");
      return { profile };
    },

    "profiles-load": async (msg) => {
      const result = await Profiles.load(msg.id, msg.options || {});
      return result;
    },

    "profiles-update": async (msg) => {
      const result = await Profiles.update(msg.id);
      return result;
    },

    "profiles-remove": async (msg) => {
      const result = await Profiles.remove(msg.id);
      return result;
    },

    "profiles-export": async (msg) => {
      const data = await Profiles.exportProfile(msg.id);
      return { data };
    },

    "profiles-export-all": async () => {
      const data = await Profiles.exportAll();
      return { data };
    },

    "profiles-import": async (msg) => {
      const result = await Profiles.importProfile(msg.data);
      return result;
    },

    // ═══════════════════════════════
    // DIFF-BASED DETECTION
    // ═══════════════════════════════
    "diff-compare": (msg) => {
      const analysis = DiffDetector.compareResponses(msg.baseline, msg.modified, msg.options || {});
      return { analysis };
    },

    "diff-similarity": (msg) => {
      const result = DiffDetector.isSignificantlyDifferent(msg.baseline, msg.modified, msg.threshold);
      return { result };
    },

    // ═══════════════════════════════
    // INJECTION: OS COMMAND
    // ═══════════════════════════════
    "inject-cmd-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await CmdInjection.testParameter(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-cmd-abort": () => {
      CmdInjection.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // INJECTION: LDAP
    // ═══════════════════════════════
    "inject-ldap-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await LDAPInjection.testParameter(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-ldap-abort": () => {
      LDAPInjection.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // INJECTION: XXE
    // ═══════════════════════════════
    "inject-xxe-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await XXEInjection.testEndpoint(msg.url, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-xxe-abort": () => {
      XXEInjection.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // INJECTION: SSTI
    // ═══════════════════════════════
    "inject-ssti-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await SSTIInjection.testParameter(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-ssti-abort": () => {
      SSTIInjection.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // INJECTION: CRLF
    // ═══════════════════════════════
    "inject-crlf-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await CRLFInjection.testParameter(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-crlf-abort": () => {
      CRLFInjection.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // INJECTION: NOSQL
    // ═══════════════════════════════
    "inject-nosql-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await NoSQLInjection.testParameter(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-nosql-json-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await NoSQLInjection.testJsonEndpoint(msg.url, msg.body, msg.field, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-nosql-auth-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await NoSQLInjection.testAuthBypass(msg.url, msg.usernameField, msg.passwordField, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-nosql-abort": () => {
      NoSQLInjection.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // JS ANALYSIS
    // ═══════════════════════════════
    "js-analyze-url": async (msg) => {
      const result = await JSAnalysis.analyzeUrl(msg.url);
      const findings = JSAnalysis.toFindings(result);
      findings.forEach((f) => FindingsManager.add(f));
      return { result, findingsCount: findings.length };
    },

    "js-analyze-multiple": async (msg) => {
      const results = await JSAnalysis.analyzeMultiple(msg.urls);
      let totalFindings = 0;
      results.forEach((r) => {
        const findings = JSAnalysis.toFindings(r);
        findings.forEach((f) => FindingsManager.add(f));
        totalFindings += findings.length;
      });
      return { results, totalFindings };
    },

    "js-analyze-page": (msg) => {
      const result = JSAnalysis.analyzePageScripts(msg.data);
      return { result };
    },

    // ═══════════════════════════════
    // TECHNOLOGY FINGERPRINTING
    // ═══════════════════════════════
    "fingerprint-url": async (msg) => {
      const result = await TechFingerprint.fingerprintUrl(msg.url);
      const findings = TechFingerprint.toFindings(result);
      findings.forEach((f) => FindingsManager.add(f));
      return { result, findings };
    },

    // ═══════════════════════════════
    // SUBDOMAIN DISCOVERY
    // ═══════════════════════════════
    "subdomain-enumerate": async (msg) => {
      if (!state.armed) return { error: "Reticle is not armed" };
      const result = await SubdomainDiscovery.enumerate(msg.domain, msg.options || {});
      const findings = SubdomainDiscovery.toFindings(result);
      findings.forEach((f) => FindingsManager.add(f));
      return { result, findings };
    },

    "subdomain-abort": () => {
      SubdomainDiscovery.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // API SCHEMA DISCOVERY
    // ═══════════════════════════════
    "api-discover": async (msg) => {
      if (!state.armed) return { error: "Reticle is not armed" };
      if (!ScopeManager.isInScope(msg.url)) return { error: "URL is out of scope" };
      const origin = new URL(msg.url).origin;
      const result = await APIDiscovery.discoverSchemas(origin);
      const findings = APIDiscovery.toFindings(result);
      findings.forEach((f) => FindingsManager.add(f));
      return { result, findings };
    },

    "api-abort": () => {
      APIDiscovery.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // SSRF TESTING
    // ═══════════════════════════════
    "ssrf-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await SSRFTesting.testParameter(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "ssrf-detect-params": (msg) => {
      return { candidates: SSRFTesting.detectUrlParams(msg.url) };
    },

    "ssrf-abort": () => {
      SSRFTesting.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // DESERIALIZATION
    // ═══════════════════════════════
    "deser-detect": (msg) => {
      const found = DeserializationTester.detectSerialized(msg.data);
      return { found };
    },

    "deser-test-param": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await DeserializationTester.testParameter(msg.url, msg.param, msg.format, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "deser-abort": () => {
      DeserializationTester.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // OPEN REDIRECT
    // ═══════════════════════════════
    "redirect-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await OpenRedirect.testParameter(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "redirect-auto-detect": (msg) => {
      return { candidates: OpenRedirect.autoDetect(msg.url) };
    },

    "redirect-abort": () => {
      OpenRedirect.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // CORS DEEP TESTING
    // ═══════════════════════════════
    "cors-deep-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await CORSDeepTest.testEndpoint(msg.url, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "cors-deep-abort": () => {
      CORSDeepTest.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // HTTP SMUGGLING
    // ═══════════════════════════════
    "smuggling-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await HTTPSmuggling.testAll(msg.url);
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "smuggling-abort": () => {
      HTTPSmuggling.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // IDOR
    // ═══════════════════════════════
    "idor-detect": (msg) => {
      return { candidates: IDORScanner.detectIdParams(msg.url) };
    },

    "idor-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await IDORScanner.testParameter(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "idor-abort": () => {
      IDORScanner.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // RATE LIMIT
    // ═══════════════════════════════
    "rate-limit-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await RateLimitTester.test(msg.config);
      if (result.findings) result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "rate-limit-bypass": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await RateLimitTester.testWithBypass(msg.config);
      if (result.findings) result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "rate-limit-abort": () => {
      RateLimitTester.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // BUSINESS LOGIC
    // ═══════════════════════════════
    "bizlogic-fuzz": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await BusinessLogicFuzzer.fuzzRequest(msg.request, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "bizlogic-workflow": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await BusinessLogicFuzzer.fuzzWorkflow(msg.steps, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "bizlogic-abort": () => {
      BusinessLogicFuzzer.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // JWT ANALYZER
    // ═══════════════════════════════
    "jwt-decode": (msg) => {
      return { result: JWTAnalyzer.decode(msg.token) };
    },

    "jwt-analyze": (msg) => {
      const result = JWTAnalyzer.analyze(msg.token);
      if (result.findings) {
        result.findings.forEach((f) => {
          FindingsManager.add({ ...f, url: msg.url || "", module: "jwt" });
        });
      }
      return { result };
    },

    "jwt-test-none": async (msg) => {
      const result = await JWTAnalyzer.testNoneAlgorithm(msg.url, msg.token, msg.headerName);
      if (result.finding) FindingsManager.add(result.finding);
      return { result };
    },

    "jwt-brute-force": async (msg) => {
      const result = await JWTAnalyzer.bruteForceSecret(msg.token, msg.wordlist || null);
      if (result.found) {
        FindingsManager.add({
          severity: "critical",
          category: "JWT Security",
          title: "JWT HMAC secret cracked",
          description: `The JWT signing secret was found via brute-force: "${result.secret}"`,
          url: msg.url || "",
          evidence: `Secret: ${result.secret}\nTested: ${result.tested} candidates`,
          module: "jwt",
        });
      }
      return { result };
    },

    "jwt-detect": (msg) => {
      return { tokens: JWTAnalyzer.detectTokens(msg.data) };
    },

    // ═══════════════════════════════
    // REPORT GENERATOR
    // ═══════════════════════════════
    "report-generate": (msg) => {
      const findings = FindingsManager.getAll();
      const html = ReportGenerator.generateHTML(findings, msg.metadata || {});
      return { html };
    },

    "report-download": (msg) => {
      const findings = FindingsManager.getAll();
      const html = ReportGenerator.generateHTML(findings, msg.metadata || {});
      const blob = new Blob([html], { type: "text/html" });
      const url = URL.createObjectURL(blob);
      browser.downloads.download({
        url,
        filename: msg.filename || "reticle-report.html",
        saveAs: true,
      }).then(() => setTimeout(() => URL.revokeObjectURL(url), 10000));
      return { success: true };
    },

    // ═══════════════════════════════
    // OAST (Out-of-Band Testing)
    // ═══════════════════════════════
    "oast-configure": (msg) => {
      OASTModule.configure(msg.config);
      return { config: OASTModule.getConfig() };
    },

    "oast-get-config": () => {
      return { config: OASTModule.getConfig() };
    },

    "oast-generate-payloads": (msg) => {
      return { payloads: OASTModule.generatePayloads(msg.type || "all") };
    },

    "oast-start-polling": () => {
      OASTModule.startPolling();
      return { polling: true };
    },

    "oast-stop-polling": () => {
      OASTModule.stopPolling();
      return { polling: false };
    },

    "oast-check": async () => {
      const interactions = await OASTModule.checkInteractions();
      return { interactions, total: OASTModule.getInteractions().length };
    },

    "oast-get-interactions": () => {
      return { interactions: OASTModule.getInteractions() };
    },

    "oast-clear": () => {
      OASTModule.clear();
      return { success: true };
    },

    // ═══════════════════════════════
    // HTML INJECTION & PATH INJECTION
    // ═══════════════════════════════
    "inject-html-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await HTMLInjection.testParameter(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-html-path-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await HTMLInjection.testPathSegments(msg.url, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "inject-html-abort": () => {
      HTMLInjection.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // DOM-BASED XSS
    // ═══════════════════════════════
    "dom-xss-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await DOMXSSDetector.testUrl(msg.url, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "dom-xss-abort": () => {
      DOMXSSDetector.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // RETIRE.JS LIBRARY SCANNING
    // ═══════════════════════════════
    "retire-scan-url": async (msg) => {
      const results = await RetireJS.scanUrl(msg.url);
      const findings = RetireJS.toFindings(results, msg.pageUrl || msg.url);
      findings.forEach((f) => FindingsManager.add(f));
      return { results, findings };
    },

    "retire-scan-page": async (msg) => {
      const results = await RetireJS.scanPage(msg.scriptUrls || []);
      const findings = RetireJS.toFindings(results, msg.pageUrl);
      findings.forEach((f) => FindingsManager.add(f));
      return { results, findings };
    },

    // ═══════════════════════════════
    // AUTH CHECKS
    // ═══════════════════════════════
    "auth-check-password-policy": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await AuthChecks.testPasswordPolicy(msg.url, msg.config);
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "auth-check-enumeration": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await AuthChecks.testAccountEnumeration(msg.url, msg.config);
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "auth-check-session-fixation": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await AuthChecks.testSessionFixation(msg.url, msg.config);
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "auth-check-logout": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await AuthChecks.testLogoutVerification(msg.logoutUrl, msg.protectedUrl, msg.config || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    // ═══════════════════════════════
    // INPUT CHECKS
    // ═══════════════════════════════
    "input-check-upload": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await InputChecks.testFileUpload(msg.url, msg.config || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "input-check-methods": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await InputChecks.testMethodTampering(msg.url, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "input-check-hpp": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await InputChecks.testParameterPollution(msg.url, msg.param, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    // ═══════════════════════════════
    // INFRASTRUCTURE CHECKS
    // ═══════════════════════════════
    "infra-well-known": async (msg) => {
      const result = await InfraChecks.checkWellKnown(msg.origin);
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "infra-error-handling": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await InfraChecks.testErrorHandling(msg.origin);
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "infra-tls": async (msg) => {
      const result = await InfraChecks.checkTLS(msg.origin);
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    // ═══════════════════════════════
    // CLIENT-SIDE CHECKS
    // ═══════════════════════════════
    "client-check-csp": (msg) => {
      const findings = ClientChecks.analyzeCSP(msg.cspHeader, msg.url);
      findings.forEach((f) => FindingsManager.add(f));
      return { findings };
    },

    "client-check-clickjacking": async (msg) => {
      const findings = await ClientChecks.testClickjacking(msg.url);
      findings.forEach((f) => FindingsManager.add(f));
      return { findings };
    },

    "client-check-sourcemaps": async (msg) => {
      const findings = await ClientChecks.checkSourceMaps(msg.scriptUrls || []);
      findings.forEach((f) => FindingsManager.add(f));
      return { findings };
    },

    "client-check-sensitive-url": (msg) => {
      const findings = ClientChecks.checkSensitiveDataInUrl(msg.url);
      findings.forEach((f) => FindingsManager.add(f));
      return { findings };
    },

    // ═══════════════════════════════
    // RACE CONDITION TESTING
    // ═══════════════════════════════
    "race-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.request.url)) return { result: { error: "URL is out of scope" } };
      const result = await RaceConditionTester.test(msg.request, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "race-abort": () => {
      RaceConditionTester.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // MASS ASSIGNMENT
    // ═══════════════════════════════
    "mass-assign-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await MassAssignment.testEndpoint(msg.url, msg.body, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "mass-assign-abort": () => {
      MassAssignment.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // OAUTH FLAWS
    // ═══════════════════════════════
    "oauth-detect": async (msg) => {
      const endpoints = await OAuthFlaws.detectEndpoints(msg.origin);
      return { endpoints };
    },

    "oauth-test-flow": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      const result = await OAuthFlaws.testAuthorizationFlow(msg.url, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "oauth-check-oidc": async (msg) => {
      const result = await OAuthFlaws.checkOIDCConfig(msg.origin);
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "oauth-abort": () => {
      OAuthFlaws.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // PAYLOAD ENCODER/DECODER
    // ═══════════════════════════════
    "encoder-transform": (msg) => {
      const result = PayloadEncoder.transform(msg.input, msg.method);
      if (result instanceof Promise) {
        return result;
      }
      return result;
    },

    "encoder-chain": (msg) => {
      return PayloadEncoder.chain(msg.input, msg.methods);
    },

    "encoder-auto-decode": (msg) => {
      return { results: PayloadEncoder.autoDecode(msg.input) };
    },

    "encoder-get-methods": () => {
      return { methods: PayloadEncoder.getAvailableMethods() };
    },

    // ═══════════════════════════════
    // GRAPHQL ATTACKS
    // ═══════════════════════════════
    "graphql-test": async (msg) => {
      if (!state.armed) return { result: { error: "Reticle is not armed" } };
      if (!ScopeManager.isInScope(msg.url)) return { result: { error: "URL is out of scope" } };
      const result = await GraphQLAttacks.testEndpoint(msg.url, msg.options || {});
      result.findings.forEach((f) => FindingsManager.add(f));
      return { result };
    },

    "graphql-introspection": async (msg) => {
      const result = await GraphQLAttacks.testIntrospection(msg.url, msg.headers || []);
      return { result };
    },

    "graphql-abort": () => {
      GraphQLAttacks.abort();
      return { success: true };
    },

    // ═══════════════════════════════
    // SHORTCUTS
    // ═══════════════════════════════
    "shortcuts-get-all": () => {
      return { shortcuts: Shortcuts.getAll() };
    },

    "shortcuts-execute": async (msg) => {
      await Shortcuts.handleAction(msg.action);
      return { success: true };
    },

    // ═══════════════════════════════
    // AUTO-SCAN
    // ═══════════════════════════════
    "autoscan-set-enabled": (msg) => {
      AutoScan.setEnabled(msg.value);
      return { enabled: msg.value };
    },

    "autoscan-get-status": () => {
      return AutoScan.getStatus();
    },

    "autoscan-configure": (msg) => {
      AutoScan.configure(msg.config);
      return { config: AutoScan.getConfig() };
    },

    "autoscan-get-config": () => {
      return { config: AutoScan.getConfig() };
    },

    "autoscan-reset": () => {
      AutoScan.reset();
      return { success: true };
    },

    // ═══════════════════════════════
    // REPORT (filtered for quality)
    // ═══════════════════════════════
    "report-generate-filtered": (msg) => {
      const allFindings = FindingsManager.getAll();
      const filtered = FalsePositiveFilter.filterForReport(allFindings);
      const html = ReportGenerator.generateHTML(filtered, msg.metadata || {});
      return { html, totalFindings: allFindings.length, reportedFindings: filtered.length };
    },

    "report-download-filtered": (msg) => {
      const allFindings = FindingsManager.getAll();
      const filtered = FalsePositiveFilter.filterForReport(allFindings);
      const html = ReportGenerator.generateHTML(filtered, msg.metadata || {});
      const blob = new Blob([html], { type: "text/html" });
      const url = URL.createObjectURL(blob);
      browser.downloads.download({
        url,
        filename: msg.filename || "reticle-report.html",
        saveAs: true,
      }).then(() => setTimeout(() => URL.revokeObjectURL(url), 10000));
      return { success: true, reported: filtered.length, total: allFindings.length };
    },

    // ═══════════════════════════════
    // TOOLS PANEL
    // ═══════════════════════════════
    "open-tools-panel": () => {
      browser.tabs.create({ url: browser.runtime.getURL("panel/tools.html") });
      return { success: true };
    },
  };
})();
