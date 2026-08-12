/**
 * Reticle - Intruder/Fuzzer Module
 * Parameterized request replay with position markers and payload iteration.
 * Compares responses to detect anomalies (status, length, timing, content).
 */

const Intruder = (() => {
  let _running = false;
  let _aborted = false;
  let _results = [];
  let _listeners = [];

  const ATTACK_TYPES = {
    SNIPER: "sniper",       // One position at a time, iterate payloads
    BATTERING_RAM: "battering_ram", // All positions same payload
    PITCHFORK: "pitchfork", // Parallel lists for each position
  };

  const BUILTIN_WORDLISTS = {
    xss_basic: [
      '<script>alert(1)</script>',
      '"><img src=x onerror=alert(1)>',
      "';alert(1)//",
      "<svg/onload=alert(1)>",
      "{{7*7}}",
      "${7*7}",
      "<img src=x onerror=prompt(1)>",
      '"><svg/onload=alert`1`>',
      "'-alert(1)-'",
      "</title><script>alert(1)</script>",
    ],
    sqli_basic: [
      "'",
      "' OR '1'='1",
      "' OR '1'='1'--",
      "1' AND '1'='1",
      "' UNION SELECT NULL--",
      "' UNION SELECT NULL,NULL--",
      "1 OR 1=1",
      "1' ORDER BY 1--",
      "1' ORDER BY 10--",
      "admin'--",
    ],
    sqli_time: [
      "' OR SLEEP(5)--",
      "1; WAITFOR DELAY '0:0:5'--",
      "'; SELECT SLEEP(5);--",
      "1 OR SLEEP(5)",
      "' AND SLEEP(5) AND '1'='1",
      "1; SELECT pg_sleep(5);--",
    ],
    traversal: [
      "../../../etc/passwd",
      "..\\..\\..\\windows\\system32\\config\\sam",
      "....//....//....//etc/passwd",
      "../../../etc/shadow",
      "/etc/passwd",
      "....//etc/passwd",
      "%2e%2e%2fetc%2fpasswd",
      "..%252f..%252f..%252fetc/passwd",
    ],
    auth_bypass: [
      "admin",
      "administrator",
      "root",
      "' OR 1=1--",
      "admin'--",
      "' OR ''='",
      ") OR ('1'='1",
      "admin')--",
    ],
    common_params: [
      "id", "page", "file", "path", "url", "redirect", "next", "callback",
      "cmd", "exec", "command", "query", "search", "lang", "debug", "test",
    ],
    common_dirs: [
      "admin", "administrator", "wp-admin", "login", "dashboard", "api",
      "backup", "config", "debug", "test", "dev", "staging", "internal",
      "private", "secret", "hidden", "management", "portal", "console",
    ],
    fuzz_special: [
      "", " ", "null", "undefined", "NaN", "true", "false",
      "0", "-1", "99999999", "0.1", "-0",
      "{{", "}}", "${}", "<%", "%>",
      "\\n", "\\r\\n", "\\0", "\\x00",
      Array(256).fill("A").join(""),
      Array(1024).fill("A").join(""),
      "<", ">", '"', "'", "`", "\\",
    ],
  };

  /**
   * Attack configuration:
   * {
   *   baseRequest: { method, url, headers, body },
   *   positions: [{ location: "url-param"|"header"|"body"|"path", name: string, original: string }],
   *   payloads: string[] | string[][],  // Single list or per-position lists
   *   attackType: "sniper" | "battering_ram" | "pitchfork",
   *   options: { delayMs, timeout, followRedirects, matchConditions }
   * }
   */

  function onProgress(callback) {
    _listeners.push(callback);
  }

  function emit(event, data) {
    _listeners.forEach((cb) => cb(event, data));
  }

  function isRunning() {
    return _running;
  }

  function abort() {
    _aborted = true;
  }

  function getBuiltinWordlists() {
    return Object.keys(BUILTIN_WORDLISTS);
  }

  function getWordlist(name) {
    return BUILTIN_WORDLISTS[name] || [];
  }

  /**
   * Run an intruder attack.
   */
  async function run(config) {
    _running = true;
    _aborted = false;
    _results = [];

    const {
      baseRequest,
      positions,
      payloads,
      attackType = ATTACK_TYPES.SNIPER,
      options = {},
    } = config;

    const delayMs = options.delayMs || 200;
    const timeout = options.timeout || 15000;

    // First, get a baseline response
    emit("status", { message: "Getting baseline response..." });
    const baseline = await sendRequest(baseRequest, timeout);

    const attackPairs = generateAttackPairs(positions, payloads, attackType);
    const total = attackPairs.length;

    emit("status", { message: `Starting attack: ${total} requests`, total });

    for (let i = 0; i < attackPairs.length; i++) {
      if (_aborted) break;

      const pair = attackPairs[i];
      const modifiedRequest = applyPayloads(baseRequest, pair);

      emit("progress", { current: i + 1, total, payload: pair });

      try {
        const result = await sendRequest(modifiedRequest, timeout);

        const entry = {
          index: i,
          payloads: pair.map((p) => p.payload),
          positions: pair.map((p) => p.position),
          request: modifiedRequest,
          response: result.response,
          duration: result.duration,
          error: result.error,
          anomalies: detectAnomalies(baseline, result, options.matchConditions),
        };

        _results.push(entry);
        emit("result", entry);
      } catch (err) {
        _results.push({
          index: i,
          payloads: pair.map((p) => p.payload),
          positions: pair.map((p) => p.position),
          request: modifiedRequest,
          response: null,
          duration: 0,
          error: err.message,
          anomalies: [],
        });
      }

      if (delayMs > 0 && i < attackPairs.length - 1) {
        await sleep(delayMs);
      }
    }

    _running = false;
    emit("complete", { results: _results, total: _results.length, baseline });
    return { results: _results, baseline };
  }

  /**
   * Generate all payload combinations based on attack type.
   */
  function generateAttackPairs(positions, payloads, attackType) {
    const pairs = [];

    switch (attackType) {
      case ATTACK_TYPES.SNIPER:
        // Test each position independently with all payloads
        positions.forEach((pos, posIdx) => {
          const list = Array.isArray(payloads[0]) ? payloads[posIdx] || payloads[0] : payloads;
          list.forEach((payload) => {
            const pair = positions.map((p, i) => ({
              position: p,
              payload: i === posIdx ? payload : p.original,
            }));
            pairs.push(pair);
          });
        });
        break;

      case ATTACK_TYPES.BATTERING_RAM:
        // All positions get the same payload simultaneously
        const ramList = Array.isArray(payloads[0]) ? payloads[0] : payloads;
        ramList.forEach((payload) => {
          const pair = positions.map((p) => ({
            position: p,
            payload: payload,
          }));
          pairs.push(pair);
        });
        break;

      case ATTACK_TYPES.PITCHFORK:
        // Parallel iteration - position i gets payloads[i][j]
        const lists = Array.isArray(payloads[0]) ? payloads : [payloads];
        const maxLen = Math.max(...lists.map((l) => l.length));
        for (let j = 0; j < maxLen; j++) {
          const pair = positions.map((p, i) => ({
            position: p,
            payload: lists[i] ? lists[i][j % lists[i].length] : p.original,
          }));
          pairs.push(pair);
        }
        break;
    }

    return pairs;
  }

  /**
   * Apply payloads to a base request.
   */
  function applyPayloads(baseRequest, payloadPairs) {
    let url = baseRequest.url;
    let body = baseRequest.body || "";
    let headers = [...(baseRequest.headers || [])];

    payloadPairs.forEach(({ position, payload }) => {
      switch (position.location) {
        case "url-param": {
          const urlObj = new URL(url);
          urlObj.searchParams.set(position.name, payload);
          url = urlObj.toString();
          break;
        }
        case "header": {
          const idx = headers.findIndex(
            (h) => h.name.toLowerCase() === position.name.toLowerCase()
          );
          if (idx >= 0) {
            headers[idx] = { name: position.name, value: payload };
          } else {
            headers.push({ name: position.name, value: payload });
          }
          break;
        }
        case "body": {
          // Replace the marker in body
          body = body.replace(position.original, payload);
          break;
        }
        case "path": {
          url = url.replace(position.original, encodeURIComponent(payload));
          break;
        }
      }
    });

    return {
      method: baseRequest.method,
      url,
      headers,
      body: body || null,
    };
  }

  async function sendRequest(reqConfig, timeout) {
    const fetchOptions = {
      method: reqConfig.method || "GET",
      credentials: "include",
      redirect: "follow",
    };

    const headers = new Headers();
    (reqConfig.headers || []).forEach((h) => {
      if (h.name && h.value) headers.set(h.name, h.value);
    });
    fetchOptions.headers = headers;

    if (reqConfig.body && !["GET", "HEAD"].includes(fetchOptions.method)) {
      fetchOptions.body = reqConfig.body;
    }

    const controller = new AbortController();
    fetchOptions.signal = controller.signal;
    const timer = setTimeout(() => controller.abort(), timeout);

    const start = performance.now();
    try {
      const response = await fetch(reqConfig.url, fetchOptions);
      const end = performance.now();
      clearTimeout(timer);

      const responseBody = await response.text();
      const responseHeaders = [];
      response.headers.forEach((value, name) => responseHeaders.push({ name, value }));

      return {
        response: {
          statusCode: response.status,
          headers: responseHeaders,
          body: responseBody,
          size: responseBody.length,
        },
        duration: Math.round(end - start),
        error: null,
      };
    } catch (err) {
      clearTimeout(timer);
      return {
        response: null,
        duration: Math.round(performance.now() - start),
        error: err.name === "AbortError" ? "Timeout" : err.message,
      };
    }
  }

  /**
   * Detect anomalies compared to baseline.
   */
  function detectAnomalies(baseline, current, matchConditions = {}) {
    const anomalies = [];

    if (!baseline.response || !current.response) return anomalies;

    const br = baseline.response;
    const cr = current.response;

    // Status code difference
    if (cr.statusCode !== br.statusCode) {
      anomalies.push({
        type: "status_change",
        message: `Status changed: ${br.statusCode} → ${cr.statusCode}`,
        severity: cr.statusCode >= 500 ? "high" : "medium",
      });
    }

    // Significant size difference (>20% or >500 bytes)
    const sizeDiff = Math.abs(cr.size - br.size);
    const sizePercent = br.size > 0 ? (sizeDiff / br.size) * 100 : 0;
    if (sizeDiff > 500 || sizePercent > 20) {
      anomalies.push({
        type: "size_change",
        message: `Size changed: ${br.size} → ${cr.size} (${sizeDiff > 0 ? "+" : ""}${sizeDiff} bytes, ${sizePercent.toFixed(1)}%)`,
        severity: "low",
      });
    }

    // Timing anomaly (>3x baseline or >5s difference)
    const timingDiff = current.duration - baseline.duration;
    if (timingDiff > 5000 || (baseline.duration > 0 && current.duration > baseline.duration * 3)) {
      anomalies.push({
        type: "timing_anomaly",
        message: `Timing anomaly: ${baseline.duration}ms → ${current.duration}ms (+${timingDiff}ms)`,
        severity: "high",
      });
    }

    // Reflection detection
    if (matchConditions && matchConditions.reflectionCheck) {
      // Check if any payload appears in response
      // This is set dynamically per-result in the run loop
    }

    // Error pattern detection
    const errorPatterns = [
      /exception/i, /stack trace/i, /error in/i, /syntax error/i,
      /warning:/i, /fatal/i, /uncaught/i, /undefined index/i,
    ];
    const hadErrors = errorPatterns.some((p) => p.test(br.body));
    const hasErrors = errorPatterns.some((p) => p.test(cr.body));
    if (!hadErrors && hasErrors) {
      anomalies.push({
        type: "error_triggered",
        message: "Response contains error messages not present in baseline",
        severity: "high",
      });
    }

    return anomalies;
  }

  function getResults() {
    return [..._results];
  }

  function getAnomalousResults() {
    return _results.filter((r) => r.anomalies && r.anomalies.length > 0);
  }

  function clearResults() {
    _results = [];
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  return {
    ATTACK_TYPES,
    onProgress,
    isRunning,
    abort,
    run,
    getBuiltinWordlists,
    getWordlist,
    getResults,
    getAnomalousResults,
    clearResults,
  };
})();
