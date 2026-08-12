/**
 * Reticle - JavaScript Analysis Module
 * Parses JS files for hardcoded secrets, internal endpoints, dangerous sinks,
 * and sensitive data patterns. Works on scripts already loaded by the browser.
 */

const JSAnalysis = (() => {
  let _running = false;
  let _aborted = false;
  let _results = [];

  // Secret patterns with severity
  const SECRET_PATTERNS = [
    { name: "AWS Access Key", pattern: /AKIA[0-9A-Z]{16}/g, severity: "critical" },
    { name: "AWS Secret Key", pattern: /(?:aws_secret_access_key|AWS_SECRET)['":\s=]+([A-Za-z0-9/+=]{40})/gi, severity: "critical" },
    { name: "Google API Key", pattern: /AIza[0-9A-Za-z_-]{35}/g, severity: "high" },
    { name: "Google OAuth", pattern: /[0-9]+-[a-z0-9_]{32}\.apps\.googleusercontent\.com/g, severity: "high" },
    { name: "GitHub Token", pattern: /gh[pousr]_[A-Za-z0-9_]{36,}/g, severity: "critical" },
    { name: "Slack Token", pattern: /xox[baprs]-[0-9]{10,}-[A-Za-z0-9]{10,}/g, severity: "critical" },
    { name: "Stripe Key", pattern: /sk_live_[0-9a-zA-Z]{24,}/g, severity: "critical" },
    { name: "Stripe Publishable", pattern: /pk_live_[0-9a-zA-Z]{24,}/g, severity: "medium" },
    { name: "Heroku API Key", pattern: /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g, severity: "medium" },
    { name: "JWT Token", pattern: /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, severity: "high" },
    { name: "Private Key", pattern: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g, severity: "critical" },
    { name: "Bearer Token", pattern: /[Bb]earer\s+[A-Za-z0-9_\-.~+/]+=*/g, severity: "high" },
    { name: "Basic Auth", pattern: /[Bb]asic\s+[A-Za-z0-9+/]{10,}={0,2}/g, severity: "high" },
    { name: "Password in Code", pattern: /(?:password|passwd|pwd|secret)[\s]*[=:]\s*['"][^'"]{4,}['"]/gi, severity: "high" },
    { name: "API Key Generic", pattern: /(?:api[_-]?key|apikey|api_secret)[\s]*[=:]\s*['"][^'"]{8,}['"]/gi, severity: "high" },
    { name: "Firebase URL", pattern: /https:\/\/[a-z0-9-]+\.firebaseio\.com/g, severity: "medium" },
    { name: "Mailgun Key", pattern: /key-[0-9a-zA-Z]{32}/g, severity: "high" },
    { name: "Twilio SID", pattern: /AC[a-z0-9]{32}/g, severity: "high" },
    { name: "SendGrid Key", pattern: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g, severity: "critical" },
    { name: "Square Token", pattern: /sq0[a-z]{3}-[A-Za-z0-9_-]{22,}/g, severity: "high" },
  ];

  // Endpoint patterns
  const ENDPOINT_PATTERNS = [
    /['"`](\/api\/[^'"`\s]{2,})['"`]/g,
    /['"`](\/v[0-9]+\/[^'"`\s]{2,})['"`]/g,
    /['"`](https?:\/\/[^'"`\s]{5,})['"`]/g,
    /['"`](\/graphql[^'"`\s]*)['"`]/g,
    /['"`](\/rest\/[^'"`\s]{2,})['"`]/g,
    /['"`](\/internal\/[^'"`\s]{2,})['"`]/g,
    /['"`](\/admin\/[^'"`\s]{2,})['"`]/g,
    /['"`](\/debug\/[^'"`\s]{2,})['"`]/g,
    /['"`](\/private\/[^'"`\s]{2,})['"`]/g,
    /fetch\s*\(\s*['"`]([^'"`\s]+)['"`]/g,
    /\.(?:get|post|put|delete|patch)\s*\(\s*['"`]([^'"`\s]+)['"`]/g,
    /XMLHttpRequest.*open\s*\(\s*['"][^'"]+['"]\s*,\s*['"`]([^'"`]+)['"`]/g,
  ];

  // Dangerous sinks that could lead to DOM XSS
  const DANGEROUS_SINKS = [
    { pattern: /\.innerHTML\s*=/, name: "innerHTML assignment", severity: "medium" },
    { pattern: /\.outerHTML\s*=/, name: "outerHTML assignment", severity: "medium" },
    { pattern: /document\.write\s*\(/, name: "document.write()", severity: "high" },
    { pattern: /document\.writeln\s*\(/, name: "document.writeln()", severity: "high" },
    { pattern: /eval\s*\(/, name: "eval()", severity: "high" },
    { pattern: /Function\s*\(/, name: "Function constructor", severity: "high" },
    { pattern: /setTimeout\s*\(\s*['"`]/, name: "setTimeout with string", severity: "medium" },
    { pattern: /setInterval\s*\(\s*['"`]/, name: "setInterval with string", severity: "medium" },
    { pattern: /\.insertAdjacentHTML\s*\(/, name: "insertAdjacentHTML()", severity: "medium" },
    { pattern: /location\s*=/, name: "location assignment", severity: "medium" },
    { pattern: /location\.href\s*=/, name: "location.href assignment", severity: "medium" },
    { pattern: /window\.open\s*\(/, name: "window.open()", severity: "low" },
    { pattern: /\.src\s*=\s*[^'"]\S/, name: "dynamic src assignment", severity: "low" },
    { pattern: /postMessage\s*\(/, name: "postMessage()", severity: "info" },
    { pattern: /addEventListener\s*\(\s*['"]message['"]/, name: "message event listener", severity: "info" },
  ];

  // Source patterns (user-controllable input reaching sinks)
  const SOURCE_PATTERNS = [
    { pattern: /location\.hash/, name: "location.hash" },
    { pattern: /location\.search/, name: "location.search" },
    { pattern: /location\.href/, name: "location.href (read)" },
    { pattern: /document\.referrer/, name: "document.referrer" },
    { pattern: /document\.URL/, name: "document.URL" },
    { pattern: /document\.cookie/, name: "document.cookie" },
    { pattern: /window\.name/, name: "window.name" },
    { pattern: /URLSearchParams/, name: "URLSearchParams" },
    { pattern: /\.getParameter\s*\(/, name: "getParameter()" },
  ];

  /**
   * Analyze a single JS file/content.
   */
  function analyzeScript(content, sourceUrl) {
    const findings = {
      secrets: [],
      endpoints: [],
      sinks: [],
      sources: [],
      url: sourceUrl,
    };

    // Find secrets
    for (const rule of SECRET_PATTERNS) {
      const matches = content.matchAll(rule.pattern);
      for (const match of matches) {
        const value = match[0];
        // Skip common false positives
        if (value.length < 8 || /^(true|false|null|undefined|function|return)$/i.test(value)) continue;
        if (/example|placeholder|xxx|test|demo|sample/i.test(value)) continue;

        findings.secrets.push({
          type: rule.name,
          value: value.substring(0, 80) + (value.length > 80 ? "..." : ""),
          severity: rule.severity,
          context: getContext(content, match.index, 60),
        });
      }
    }

    // Find endpoints
    const endpointSet = new Set();
    for (const pattern of ENDPOINT_PATTERNS) {
      const matches = content.matchAll(pattern);
      for (const match of matches) {
        const endpoint = match[1] || match[0];
        if (endpoint && !endpointSet.has(endpoint) && endpoint.length > 3) {
          // Skip obvious non-endpoints
          if (/\.(css|png|jpg|gif|svg|woff|ico)$/i.test(endpoint)) continue;
          if (/^(http|https|ftp|ws):\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0)/.test(endpoint)) {
            findings.endpoints.push({ url: endpoint, internal: true });
          } else {
            findings.endpoints.push({ url: endpoint, internal: false });
          }
          endpointSet.add(endpoint);
        }
      }
    }

    // Find dangerous sinks
    for (const sink of DANGEROUS_SINKS) {
      const matches = content.matchAll(new RegExp(sink.pattern.source, "g"));
      for (const match of matches) {
        findings.sinks.push({
          name: sink.name,
          severity: sink.severity,
          context: getContext(content, match.index, 80),
          line: getLineNumber(content, match.index),
        });
      }
    }

    // Find sources
    for (const source of SOURCE_PATTERNS) {
      const matches = content.matchAll(new RegExp(source.pattern.source, "g"));
      for (const match of matches) {
        findings.sources.push({
          name: source.name,
          context: getContext(content, match.index, 60),
          line: getLineNumber(content, match.index),
        });
      }
    }

    return findings;
  }

  /**
   * Analyze all scripts on a page (called with data from content script).
   */
  function analyzePageScripts(scriptData) {
    const allFindings = {
      url: scriptData.url,
      scripts: [],
      summary: { secrets: 0, endpoints: 0, sinks: 0, sources: 0 },
    };

    // Analyze external scripts
    if (scriptData.externalScripts) {
      for (const script of scriptData.externalScripts) {
        if (_aborted) break;
        const result = analyzeScript(script.content, script.src);
        result.type = "external";
        allFindings.scripts.push(result);
        allFindings.summary.secrets += result.secrets.length;
        allFindings.summary.endpoints += result.endpoints.length;
        allFindings.summary.sinks += result.sinks.length;
        allFindings.summary.sources += result.sources.length;
      }
    }

    // Analyze inline scripts
    if (scriptData.inlineScripts) {
      for (const script of scriptData.inlineScripts) {
        if (_aborted) break;
        const result = analyzeScript(script, scriptData.url);
        result.type = "inline";
        allFindings.scripts.push(result);
        allFindings.summary.secrets += result.secrets.length;
        allFindings.summary.endpoints += result.endpoints.length;
        allFindings.summary.sinks += result.sinks.length;
        allFindings.summary.sources += result.sources.length;
      }
    }

    return allFindings;
  }

  /**
   * Fetch and analyze a JS URL directly.
   */
  async function analyzeUrl(url) {
    _running = true;
    try {
      const resp = await fetch(url, { credentials: "include", signal: AbortSignal.timeout(15000) });
      const content = await resp.text();
      const result = analyzeScript(content, url);
      _running = false;
      return result;
    } catch (e) {
      _running = false;
      return { error: e.message, url };
    }
  }

  /**
   * Analyze multiple JS URLs from a page.
   */
  async function analyzeMultiple(urls) {
    _running = true;
    _aborted = false;
    const results = [];

    for (const url of urls) {
      if (_aborted) break;
      const result = await analyzeUrl(url);
      results.push(result);
      await sleep(100);
    }

    _running = false;
    return results;
  }

  /**
   * Convert analysis results into findings for the findings manager.
   */
  function toFindings(analysisResult) {
    const findings = [];
    const url = analysisResult.url || "";

    for (const secret of (analysisResult.secrets || [])) {
      findings.push({
        severity: secret.severity,
        category: "Hardcoded Secret",
        title: `${secret.type} found in JavaScript`,
        description: `A potential ${secret.type} was found hardcoded in a JavaScript file.`,
        url,
        evidence: `Value: ${secret.value}\nContext: ${secret.context}`,
        module: "js-analysis",
      });
    }

    for (const endpoint of (analysisResult.endpoints || [])) {
      if (endpoint.internal) {
        findings.push({
          severity: "medium",
          category: "Internal Endpoint Disclosure",
          title: `Internal/localhost endpoint in JavaScript`,
          description: `A reference to an internal endpoint was found in client-side JavaScript.`,
          url,
          evidence: `Endpoint: ${endpoint.url}`,
          module: "js-analysis",
        });
      }
    }

    for (const sink of (analysisResult.sinks || [])) {
      if (sink.severity === "high" || sink.severity === "critical") {
        findings.push({
          severity: sink.severity,
          category: "Dangerous JS Sink",
          title: `${sink.name} usage detected`,
          description: `A dangerous JavaScript sink was found that could lead to DOM-based XSS if user input reaches it.`,
          url,
          evidence: `Sink: ${sink.name}\nLine: ${sink.line}\nContext: ${sink.context}`,
          module: "js-analysis",
        });
      }
    }

    return findings;
  }

  function getContext(content, index, radius) {
    const start = Math.max(0, index - radius);
    const end = Math.min(content.length, index + radius);
    return content.substring(start, end).replace(/\s+/g, " ").trim();
  }

  function getLineNumber(content, index) {
    return content.substring(0, index).split("\n").length;
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return {
    analyzeScript,
    analyzePageScripts,
    analyzeUrl,
    analyzeMultiple,
    toFindings,
    isRunning,
    abort,
    SECRET_PATTERNS,
    DANGEROUS_SINKS,
  };
})();
