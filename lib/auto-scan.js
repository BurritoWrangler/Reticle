/**
 * Reticle - Auto-Scan Orchestrator
 * Automatically tests pages and parameters as the operator browses.
 * Runs non-intrusively in the background, queuing work so it doesn't
 * overwhelm the target or slow down the operator's browsing.
 */

const AutoScan = (() => {
  let _enabled = false;
  let _queue = [];
  let _processing = false;
  let _scannedUrls = new Set(); // Avoid re-scanning same URL+params combo
  let _scannedOrigins = new Set(); // Track origins we've fingerprinted
  let _config = {
    delayBetweenTests: 500,   // ms between individual test requests
    maxQueueSize: 100,
    autoFingerprint: true,    // Auto-fingerprint new origins
    autoPassive: true,        // Already handled by existing passive module
    autoXSS: true,
    autoSQLi: true,
    autoSSTI: true,
    autoCRLF: true,
    autoOpenRedirect: true,
    autoIDOR: true,
    autoCORS: true,
    autoJSAnalysis: true,
    autoHTMLInjection: true,
    autoPathInjection: true,
    skipStaticResources: true,
  };

  const STATIC_EXTENSIONS = /\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|mp4|mp3|pdf|zip|tar|gz)(\?|$)/i;

  function setEnabled(enabled) {
    _enabled = enabled;
    if (enabled && !_processing) processQueue();
  }

  function isEnabled() {
    return _enabled;
  }

  function configure(config) {
    _config = { ..._config, ...config };
  }

  function getConfig() {
    return { ..._config };
  }

  function getStatus() {
    return {
      enabled: _enabled,
      queueLength: _queue.length,
      processing: _processing,
      scannedCount: _scannedUrls.size,
    };
  }

  /**
   * Called when a new page loads within scope.
   * Queues appropriate tests based on the page content.
   */
  function onPageLoad(pageData) {
    if (!_enabled) return;
    if (!pageData || !pageData.url) return;

    const url = pageData.url;
    const origin = new URL(url).origin;

    // Skip static resources
    if (_config.skipStaticResources && STATIC_EXTENSIONS.test(url)) return;

    // Fingerprint new origins
    if (_config.autoFingerprint && !_scannedOrigins.has(origin)) {
      _scannedOrigins.add(origin);
      enqueue({ type: "fingerprint", url, priority: 1 });
      enqueue({ type: "cors", url, priority: 2 });
      enqueue({ type: "infra-checks", url, origin, priority: 2 });
      enqueue({ type: "clickjacking", url, priority: 3 });
    }

    // Auto JS analysis + Retire.js for scripts on the page
    if (_config.autoJSAnalysis && pageData.scripts) {
      const externalScripts = pageData.scripts.external || [];
      if (externalScripts.length > 0) {
        enqueue({ type: "js-analysis", urls: externalScripts.slice(0, 10), pageUrl: url, priority: 3 });
        enqueue({ type: "retire-scan", urls: externalScripts.slice(0, 10), pageUrl: url, priority: 2 });
        enqueue({ type: "source-maps", urls: externalScripts.slice(0, 10), priority: 4 });
      }
    }

    // Check for sensitive data in URL
    enqueue({ type: "sensitive-url", url, priority: 1 });

    // CSP analysis (on first page of this origin)
    if (!_scannedUrls.has("csp:" + origin)) {
      _scannedUrls.add("csp:" + origin);
      enqueue({ type: "csp-check", url, priority: 2 });
    }

    // Test URL parameters
    const urlObj = new URL(url);
    if (urlObj.searchParams.toString()) {
      const urlKey = normalizeForDedup(url);
      if (!_scannedUrls.has(urlKey)) {
        _scannedUrls.add(urlKey);
        enqueue({ type: "param-test", url, priority: 2 });
      }
    }

    // Test forms discovered on the page
    if (pageData.forms && pageData.forms.length > 0) {
      pageData.forms.forEach((form) => {
        if (form.method && form.method.toUpperCase() === "GET" && form.fields.length > 0) {
          // Build a test URL from the form
          const formUrl = buildFormUrl(form, url);
          if (formUrl) {
            const formKey = normalizeForDedup(formUrl);
            if (!_scannedUrls.has(formKey)) {
              _scannedUrls.add(formKey);
              enqueue({ type: "param-test", url: formUrl, priority: 3 });
            }
          }
        }
      });
    }

    // Check for redirect parameters
    if (_config.autoOpenRedirect) {
      const redirectParams = detectRedirectParams(url);
      if (redirectParams.length > 0) {
        enqueue({ type: "open-redirect", url, params: redirectParams, priority: 2 });
      }
    }

    // Check for ID parameters (IDOR)
    if (_config.autoIDOR) {
      const idParams = detectIdParams(url);
      if (idParams.length > 0) {
        enqueue({ type: "idor", url, params: idParams, priority: 4 });
      }
    }

    // Path injection: test URL path segments for reflection
    if (_config.autoPathInjection) {
      const urlObj = new URL(url);
      const pathSegments = urlObj.pathname.split("/").filter(Boolean);
      if (pathSegments.length > 0) {
        const pathKey = "path:" + urlObj.origin + urlObj.pathname;
        if (!_scannedUrls.has(pathKey)) {
          _scannedUrls.add(pathKey);
          enqueue({ type: "path-injection", url, priority: 4 });
        }
      }
    }
  }

  /**
   * Called when a request with parameters is observed in the logger.
   * Allows testing parameters discovered via AJAX/fetch calls too.
   */
  function onRequestObserved(details) {
    if (!_enabled) return;
    if (_config.skipStaticResources && STATIC_EXTENSIONS.test(details.url)) return;

    const urlObj = new URL(details.url);
    if (urlObj.searchParams.toString()) {
      const urlKey = normalizeForDedup(details.url);
      if (!_scannedUrls.has(urlKey)) {
        _scannedUrls.add(urlKey);
        enqueue({ type: "param-test", url: details.url, priority: 3 });
      }
    }
  }

  /**
   * Enqueue a test job.
   */
  function enqueue(job) {
    if (_queue.length >= _config.maxQueueSize) {
      // Drop lowest priority items
      _queue.sort((a, b) => a.priority - b.priority);
      _queue = _queue.slice(0, _config.maxQueueSize - 1);
    }
    _queue.push(job);
    _queue.sort((a, b) => a.priority - b.priority);
    if (!_processing) processQueue();
  }

  /**
   * Process the test queue one item at a time.
   */
  async function processQueue() {
    if (_processing || !_enabled) return;
    _processing = true;

    while (_queue.length > 0 && _enabled) {
      const job = _queue.shift();

      try {
        await executeJob(job);
      } catch (e) {
        console.error("[AutoScan] Job failed:", e.message);
      }

      // Delay between tests to avoid overwhelming target
      await sleep(_config.delayBetweenTests);
    }

    _processing = false;
  }

  /**
   * Execute a single test job.
   */
  async function executeJob(job) {
    switch (job.type) {
      case "fingerprint":
        await runFingerprint(job.url);
        break;

      case "cors":
        await runCORSTest(job.url);
        break;

      case "js-analysis":
        await runJSAnalysis(job.urls, job.pageUrl);
        break;

      case "param-test":
        await runParameterTests(job.url);
        break;

      case "open-redirect":
        await runOpenRedirectTest(job.url, job.params);
        break;

      case "idor":
        await runIDORTest(job.url, job.params);
        break;

      case "path-injection":
        await runPathInjectionTest(job.url);
        break;

      case "infra-checks":
        await runInfraChecks(job.origin);
        break;

      case "clickjacking":
        await runClickjackingCheck(job.url);
        break;

      case "retire-scan":
        await runRetireScan(job.urls, job.pageUrl);
        break;

      case "source-maps":
        await runSourceMapCheck(job.urls);
        break;

      case "sensitive-url":
        runSensitiveUrlCheck(job.url);
        break;

      case "csp-check":
        await runCSPCheck(job.url);
        break;
    }
  }

  // ── Test Runners ──

  async function runFingerprint(url) {
    const result = await TechFingerprint.fingerprintUrl(url);
    const findings = TechFingerprint.toFindings(result);
    findings.forEach((f) => addConfirmedFinding(f));
  }

  async function runCORSTest(url) {
    const result = await CORSDeepTest.testEndpoint(url);
    // Only report high+ severity CORS issues automatically
    result.findings
      .filter((f) => f.severity === "critical" || f.severity === "high")
      .forEach((f) => addConfirmedFinding(f));
  }

  async function runJSAnalysis(urls, pageUrl) {
    for (const scriptUrl of urls) {
      const result = await JSAnalysis.analyzeUrl(scriptUrl);
      if (!result.error) {
        const findings = JSAnalysis.toFindings(result);
        // Only report secrets and high-severity sinks automatically
        findings
          .filter((f) => f.severity === "critical" || f.severity === "high")
          .forEach((f) => addConfirmedFinding({ ...f, url: f.url || pageUrl }));
      }
      await sleep(100);
    }
  }

  async function runParameterTests(url) {
    const urlObj = new URL(url);
    const params = [...urlObj.searchParams.keys()];

    for (const param of params) {
      if (!_enabled) break;

      // Run fast, low-noise tests only in auto mode
      // XSS: reflection check
      if (_config.autoXSS) {
        await testReflectedXSS(url, param);
      }

      // SQLi: error-based only (fast, low false-positive)
      if (_config.autoSQLi) {
        await testErrorSQLi(url, param);
      }

      // SSTI: math expression check
      if (_config.autoSSTI) {
        await testSSTI(url, param);
      }

      // CRLF: header injection check
      if (_config.autoCRLF) {
        await testCRLF(url, param);
      }

      // HTML injection: content injection without script
      if (_config.autoHTMLInjection) {
        await testHTMLInjection(url, param);
      }

      await sleep(_config.delayBetweenTests);
    }
  }

  async function runOpenRedirectTest(url, params) {
    for (const param of params) {
      if (!_enabled) break;
      const result = await OpenRedirect.testParameter(url, param);
      result.findings.forEach((f) => addConfirmedFinding(f));
      await sleep(200);
    }
  }

  async function runIDORTest(url, params) {
    for (const param of params) {
      if (!_enabled) break;
      const result = await IDORScanner.testParameter(url, param.name);
      result.findings.forEach((f) => addConfirmedFinding(f));
      await sleep(300);
    }
  }

  // ── Lightweight inline tests with confirmation ──

  async function testReflectedXSS(baseUrl, paramName) {
    const marker = "pscope" + Math.random().toString(36).substr(2, 6);
    const payload = `">${marker}<x y=`;

    const url = new URL(baseUrl);
    url.searchParams.set(paramName, payload);

    try {
      const resp = await fetch(url.toString(), { credentials: "include", signal: AbortSignal.timeout(8000) });
      const body = await resp.text();

      // Check if our unique marker is reflected unencoded
      if (body.includes(marker) && body.includes(`">${marker}`)) {
        // Confirm: ensure it's not in a safe context (inside attribute, JS string, etc.)
        // Check it's actually in HTML context by looking for our full payload
        const idx = body.indexOf(`">${marker}<x`);
        if (idx !== -1) {
          // Confirmed reflection in HTML context
          addConfirmedFinding({
            severity: "high",
            category: "Cross-Site Scripting (XSS)",
            title: `Reflected XSS in parameter: ${paramName}`,
            description: `User input is reflected unencoded in HTML context, allowing script injection.`,
            url: baseUrl,
            evidence: `Parameter: ${paramName}\nPayload reflected unencoded in HTML body\nMarker "${marker}" found at position ${idx}`,
            module: "auto-scan",
          });
        }
      }
    } catch (e) {}
  }

  async function testErrorSQLi(baseUrl, paramName) {
    const payload = "' AND '1'='1";
    const url = new URL(baseUrl);
    const originalValue = url.searchParams.get(paramName);

    // Get baseline
    const baseBody = await fetchBody(baseUrl);
    if (!baseBody) return;

    // Inject
    url.searchParams.set(paramName, originalValue + payload);
    const injectedBody = await fetchBody(url.toString());
    if (!injectedBody) return;

    const SQL_ERRORS = [
      /SQL syntax.*?MySQL/i,
      /Warning.*?mysql_/i,
      /PostgreSQL.*?ERROR/i,
      /ORA-\d{5}/,
      /Microsoft.*?ODBC/i,
      /SQLSTATE\[/i,
      /sqlite3?\.OperationalError/i,
      /com\.mysql\.jdbc/i,
    ];

    for (const pattern of SQL_ERRORS) {
      if (pattern.test(injectedBody) && !pattern.test(baseBody)) {
        // Confirm with second payload
        const url2 = new URL(baseUrl);
        url2.searchParams.set(paramName, originalValue + "' OR '");
        const confirmBody = await fetchBody(url2.toString());

        if (confirmBody && SQL_ERRORS.some((p) => p.test(confirmBody) && !p.test(baseBody))) {
          addConfirmedFinding({
            severity: "critical",
            category: "SQL Injection",
            title: `SQL error triggered in parameter: ${paramName}`,
            description: `Database error messages detected after injecting SQL metacharacters. Confirmed with secondary payload.`,
            url: baseUrl,
            evidence: `Parameter: ${paramName}\nError pattern: ${pattern}\nConfirmed with secondary payload`,
            module: "auto-scan",
          });
          break;
        }
      }
    }
  }

  async function testSSTI(baseUrl, paramName) {
    const url = new URL(baseUrl);
    // Use a unique multiplication that won't appear naturally
    url.searchParams.set(paramName, "{{347*599}}");

    const body = await fetchBody(url.toString());
    if (!body) return;

    // 347 * 599 = 207853
    if (body.includes("207853") && !body.includes("{{347*599}}")) {
      // Confirm with different expression
      const url2 = new URL(baseUrl);
      url2.searchParams.set(paramName, "{{891*113}}");
      const body2 = await fetchBody(url2.toString());

      // 891 * 113 = 100683
      if (body2 && body2.includes("100683") && !body2.includes("{{891*113}}")) {
        addConfirmedFinding({
          severity: "critical",
          category: "Server-Side Template Injection (SSTI)",
          title: `SSTI confirmed in parameter: ${paramName}`,
          description: `Template expressions are evaluated server-side. Two independent math expressions confirmed execution.`,
          url: baseUrl,
          evidence: `Parameter: ${paramName}\n{{347*599}} → 207853 (confirmed)\n{{891*113}} → 100683 (confirmed)`,
          module: "auto-scan",
        });
      }
    }
  }

  async function testCRLF(baseUrl, paramName) {
    const marker = "rtest" + Date.now().toString(36);
    const url = new URL(baseUrl);
    url.searchParams.set(paramName, `value%0d%0aX-${marker}: 1`);

    try {
      // Build raw URL to avoid double-encoding
      const rawUrl = baseUrl.split("?")[0] + "?" +
        [...new URL(baseUrl).searchParams.entries()]
          .filter(([k]) => k !== paramName)
          .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
          .concat(`${encodeURIComponent(paramName)}=value%0d%0aX-${marker}:%201`)
          .join("&");

      const resp = await fetch(rawUrl, { credentials: "include", redirect: "manual", signal: AbortSignal.timeout(8000) });

      // Check if our header appears in response
      const headerValue = resp.headers.get(`X-${marker}`);
      if (headerValue) {
        addConfirmedFinding({
          severity: "high",
          category: "CRLF / Header Injection",
          title: `Header injection in parameter: ${paramName}`,
          description: `CRLF characters in the parameter caused a custom header to appear in the HTTP response.`,
          url: baseUrl,
          evidence: `Parameter: ${paramName}\nInjected header X-${marker} appeared in response`,
          module: "auto-scan",
        });
      }
    } catch (e) {}
  }

  async function testHTMLInjection(baseUrl, paramName) {
    const marker = "rctl_html_" + Math.random().toString(36).substr(2, 6);
    const payload = `<b>${marker}</b>`;

    const url = new URL(baseUrl);
    url.searchParams.set(paramName, payload);

    const baseBody = await fetchBody(baseUrl);
    const body = await fetchBody(url.toString());
    if (!body || !baseBody) return;

    // Check if our bold tag with marker renders unencoded
    if (body.includes(`<b>${marker}</b>`) && !baseBody.includes(marker)) {
      // Confirm with second marker
      const marker2 = "rctl_html_" + Math.random().toString(36).substr(2, 6);
      const url2 = new URL(baseUrl);
      url2.searchParams.set(paramName, `<i>${marker2}</i>`);
      const body2 = await fetchBody(url2.toString());

      if (body2 && body2.includes(`<i>${marker2}</i>`)) {
        addConfirmedFinding({
          severity: "medium",
          category: "HTML Injection",
          title: `HTML injection in parameter: ${paramName}`,
          description: `Arbitrary HTML renders in the page without encoding. Enables phishing via fake forms or misleading content.`,
          url: baseUrl,
          evidence: `Parameter: ${paramName}\nPayload: ${payload}\nConfirmed with secondary marker`,
          module: "auto-scan",
        });
      }
    }
  }

  async function runPathInjectionTest(url) {
    if (typeof HTMLInjection !== "undefined") {
      const result = await HTMLInjection.testPathSegments(url);
      result.findings.forEach((f) => addConfirmedFinding(f));
    }
  }

  async function runInfraChecks(origin) {
    if (typeof InfraChecks !== "undefined") {
      const errorResult = await InfraChecks.testErrorHandling(origin);
      errorResult.findings.forEach((f) => addConfirmedFinding(f));
      const tlsResult = await InfraChecks.checkTLS(origin);
      tlsResult.findings.forEach((f) => addConfirmedFinding(f));
    }
  }

  async function runClickjackingCheck(url) {
    if (typeof ClientChecks !== "undefined") {
      const findings = await ClientChecks.testClickjacking(url);
      findings.forEach((f) => addConfirmedFinding(f));
    }
  }

  async function runRetireScan(urls, pageUrl) {
    if (typeof RetireJS !== "undefined") {
      const results = await RetireJS.scanPage(urls);
      const findings = RetireJS.toFindings(results, pageUrl);
      findings.forEach((f) => addConfirmedFinding(f));
    }
  }

  async function runSourceMapCheck(urls) {
    if (typeof ClientChecks !== "undefined") {
      const findings = await ClientChecks.checkSourceMaps(urls);
      findings.forEach((f) => addConfirmedFinding(f));
    }
  }

  function runSensitiveUrlCheck(url) {
    if (typeof ClientChecks !== "undefined") {
      const findings = ClientChecks.checkSensitiveDataInUrl(url);
      findings.forEach((f) => addConfirmedFinding(f));
    }
  }

  async function runCSPCheck(url) {
    if (typeof ClientChecks !== "undefined") {
      try {
        const resp = await fetch(url, { credentials: "include", signal: AbortSignal.timeout(8000) });
        const csp = resp.headers.get("content-security-policy");
        const findings = ClientChecks.analyzeCSP(csp, url);
        findings.forEach((f) => addConfirmedFinding(f));
      } catch (e) {}
    }
  }

  // ── Helpers ──

  function addConfirmedFinding(finding) {
    // Run through false-positive filter before adding
    if (typeof FalsePositiveFilter !== "undefined") {
      const filtered = FalsePositiveFilter.evaluate(finding);
      if (filtered.suppressed) return;
      finding.confidence = filtered.confidence;
    }
    FindingsManager.add(finding);
  }

  function normalizeForDedup(url) {
    // Normalize: origin + path + sorted param names (ignore values)
    try {
      const u = new URL(url);
      const paramNames = [...u.searchParams.keys()].sort().join(",");
      return `${u.origin}${u.pathname}?${paramNames}`;
    } catch (e) {
      return url;
    }
  }

  function detectRedirectParams(url) {
    const urlObj = new URL(url);
    const candidates = [];
    const REDIRECT_NAMES = ["redirect", "redirect_uri", "return", "return_to", "returnUrl", "next", "url", "target", "dest", "goto", "continue", "callback"];

    urlObj.searchParams.forEach((value, key) => {
      if (REDIRECT_NAMES.includes(key.toLowerCase()) || value.startsWith("http") || value.startsWith("/")) {
        candidates.push(key);
      }
    });
    return candidates;
  }

  function detectIdParams(url) {
    const urlObj = new URL(url);
    const candidates = [];
    const ID_NAMES = [/^id$/i, /^user_?id$/i, /^account_?id$/i, /^doc_?id$/i, /^file_?id$/i, /^order_?id$/i, /^\w*_id$/i];

    urlObj.searchParams.forEach((value, key) => {
      const matchesName = ID_NAMES.some((p) => p.test(key));
      const looksNumeric = /^\d+$/.test(value);
      if (matchesName || (looksNumeric && value.length < 10)) {
        candidates.push({ name: key, value });
      }
    });
    return candidates;
  }

  function buildFormUrl(form, pageUrl) {
    try {
      const action = form.action || pageUrl;
      const url = new URL(action);
      form.fields.forEach((f) => {
        if (f.name && f.type !== "submit" && f.type !== "button") {
          url.searchParams.set(f.name, f.value || "test");
        }
      });
      return url.toString();
    } catch (e) {
      return null;
    }
  }

  async function fetchBody(url) {
    try {
      const resp = await fetch(url, { credentials: "include", signal: AbortSignal.timeout(8000) });
      return await resp.text();
    } catch (e) {
      return null;
    }
  }

  function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

  function reset() {
    _queue = [];
    _scannedUrls.clear();
    _scannedOrigins.clear();
    _processing = false;
  }

  return {
    setEnabled,
    isEnabled,
    configure,
    getConfig,
    getStatus,
    onPageLoad,
    onRequestObserved,
    enqueue,
    reset,
  };
})();
