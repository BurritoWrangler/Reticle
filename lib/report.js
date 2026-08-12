/**
 * Reticle - Report Generator
 * Produces professional HTML reports from findings with executive summary,
 * risk ratings, evidence, remediation guidance, and CVSS-style scoring.
 */

const ReportGenerator = (() => {

  const REMEDIATION = {
    "Cross-Site Scripting (XSS)": "Implement context-aware output encoding, use Content-Security-Policy headers, validate and sanitize all user input.",
    "SQL Injection": "Use parameterized queries/prepared statements, implement input validation with allowlists, employ least-privilege database accounts.",
    "OS Command Injection": "Avoid calling OS commands with user input. If unavoidable, use strict allowlists and parameterized command APIs.",
    "LDAP Injection": "Escape LDAP special characters in user input, use parameterized LDAP queries, validate input against strict patterns.",
    "XML External Entity (XXE)": "Disable external entity processing in XML parsers, use less complex data formats (JSON), validate XML against schemas.",
    "Server-Side Template Injection (SSTI)": "Use logic-less templates where possible, sandbox template execution, never pass user input directly as template code.",
    "CRLF / Header Injection": "Sanitize CR/LF characters from user input before including in HTTP headers, URL-encode output in redirect locations.",
    "NoSQL Injection": "Sanitize user input, use parameterized queries, validate data types strictly, avoid evaluating user input in queries.",
    "Server-Side Request Forgery (SSRF)": "Validate and allowlist URLs, block requests to internal networks and metadata endpoints, use network-level controls.",
    "Open Redirect": "Validate redirect targets against an allowlist of trusted domains, use relative paths instead of full URLs.",
    "CORS Misconfiguration": "Implement strict origin validation, never reflect arbitrary origins, avoid Access-Control-Allow-Credentials with wildcard origins.",
    "HTTP Request Smuggling": "Normalize front-end and back-end HTTP parsing, disable HTTP/1.1 connection reuse, use HTTP/2 end-to-end.",
    "Missing Security Header": "Add recommended security headers: HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy.",
    "Cookie Security": "Set HttpOnly, Secure, and SameSite flags on all session cookies.",
    "Broken Object-Level Authorization (IDOR)": "Implement server-side authorization checks on every object access, use indirect references, validate ownership.",
    "Missing Rate Limiting": "Implement rate limiting on authentication endpoints, API calls, and sensitive operations.",
    "Business Logic Flaw": "Implement server-side validation for all business rules, validate state transitions, enforce workflow ordering.",
    "JWT Security": "Use RS256 instead of HS256, always validate algorithm, set short expiration times, never store secrets in tokens.",
    "Insecure Deserialization": "Avoid deserializing untrusted data, use safe serialization formats (JSON), implement integrity checks.",
    "Subdomain Takeover": "Remove dangling DNS records, monitor for unclaimed subdomains, verify all CNAME targets are active.",
    "Information Disclosure": "Remove version headers (Server, X-Powered-By), disable verbose error messages in production.",
    "Vulnerable Technology": "Update to the latest stable version, subscribe to security advisories, implement a patch management process.",
    "Hardcoded Secret": "Remove secrets from source code, use environment variables or secret management services, rotate exposed credentials immediately.",
    "Transport Security": "Enforce HTTPS everywhere, implement HSTS with preloading, disable HTTP fallback.",
  };

  const SEVERITY_CONFIG = {
    critical: { color: "#e94560", label: "Critical", cvss: "9.0-10.0", weight: 10 },
    high: { color: "#ff6b35", label: "High", cvss: "7.0-8.9", weight: 7 },
    medium: { color: "#ffc107", label: "Medium", cvss: "4.0-6.9", weight: 4 },
    low: { color: "#64b5f6", label: "Low", cvss: "0.1-3.9", weight: 2 },
    info: { color: "#a0a0a0", label: "Informational", cvss: "0.0", weight: 0 },
  };

  /**
   * Generate a full HTML report.
   */
  function generateHTML(findings, metadata = {}) {
    const summary = computeSummary(findings);
    const grouped = groupByCategory(findings);
    const now = new Date().toISOString();

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Reticle Security Assessment Report</title>
<style>
${getReportCSS()}
</style>
</head>
<body>
<div class="report">

<header class="report-header">
  <h1>Security Assessment Report</h1>
  <div class="meta">
    <p><strong>Target:</strong> ${escapeHtml(metadata.target || "N/A")}</p>
    <p><strong>Assessment Date:</strong> ${metadata.date || now.split("T")[0]}</p>
    <p><strong>Assessor:</strong> ${escapeHtml(metadata.assessor || "Reticle Automated Scanner")}</p>
    <p><strong>Generated:</strong> ${now}</p>
    <p><strong>Scope:</strong> ${escapeHtml(metadata.scope || "As defined in Reticle scope configuration")}</p>
  </div>
</header>

<section class="executive-summary">
  <h2>Executive Summary</h2>
  <p>This report presents the findings from an automated security assessment conducted using Reticle. A total of <strong>${summary.total}</strong> findings were identified across <strong>${Object.keys(grouped).length}</strong> categories.</p>

  <div class="risk-summary">
    <div class="risk-item critical"><span class="count">${summary.critical}</span><span class="label">Critical</span></div>
    <div class="risk-item high"><span class="count">${summary.high}</span><span class="label">High</span></div>
    <div class="risk-item medium"><span class="count">${summary.medium}</span><span class="label">Medium</span></div>
    <div class="risk-item low"><span class="count">${summary.low}</span><span class="label">Low</span></div>
    <div class="risk-item info"><span class="count">${summary.info}</span><span class="label">Info</span></div>
  </div>

  <p><strong>Overall Risk Score:</strong> ${summary.riskScore}/10 (${summary.riskRating})</p>
  ${summary.critical > 0 ? '<p class="urgent">⚠️ Critical vulnerabilities require immediate remediation.</p>' : ""}
</section>

<section class="findings-section">
  <h2>Detailed Findings</h2>
  ${Object.entries(grouped).map(([category, items]) => renderCategory(category, items)).join("\n")}
</section>

<section class="methodology">
  <h2>Methodology</h2>
  <p>Testing was performed using Reticle v1.0.0, an operator-controlled browser-based penetration testing tool. The assessment included:</p>
  <ul>
    <li>Passive analysis of HTTP headers, cookies, and response content</li>
    <li>Active injection testing (XSS, SQLi, Command Injection, SSTI, XXE, NoSQL, LDAP, CRLF)</li>
    <li>Authentication and session management testing</li>
    <li>Business logic and authorization testing</li>
    <li>Technology fingerprinting and known vulnerability detection</li>
    <li>API discovery and schema analysis</li>
  </ul>
</section>

<footer class="report-footer">
  <p>Generated by Reticle v1.0.0 | ${now}</p>
  <p>This report is confidential and intended for authorized personnel only.</p>
</footer>

</div>
</body>
</html>`;
  }

  function renderCategory(category, findings) {
    const remediation = getRemediation(category);
    return `
  <div class="category-group">
    <h3>${escapeHtml(category)} (${findings.length})</h3>
    ${findings.map((f, i) => renderFinding(f, i + 1)).join("\n")}
    ${remediation ? `<div class="remediation"><strong>Remediation:</strong> ${escapeHtml(remediation)}</div>` : ""}
  </div>`;
  }

  function renderFinding(finding, index) {
    const sev = SEVERITY_CONFIG[finding.severity] || SEVERITY_CONFIG.info;
    const proof = buildProofSnippet(finding);
    return `
    <div class="finding" style="border-left-color: ${sev.color}">
      <div class="finding-header">
        <span class="severity-badge" style="background: ${sev.color}20; color: ${sev.color}">${sev.label}</span>
        <strong>${escapeHtml(finding.title)}</strong>
      </div>
      <p class="finding-desc">${escapeHtml(finding.description)}</p>
      <p class="finding-url"><strong>Affected URL:</strong> ${escapeHtml(finding.url)}</p>
      ${proof ? `
      <div class="proof-section">
        <strong>Proof of Concept:</strong>
        <pre class="evidence">${proof}</pre>
      </div>` : ""}
      ${finding.evidence ? `
      <div class="evidence-section">
        <strong>Evidence:</strong>
        <pre class="evidence">${escapeHtml(finding.evidence)}</pre>
      </div>` : ""}
      <div class="finding-meta">Module: ${finding.module} | Status: ${finding.status || "open"} | Confidence: ${finding.confidence || "N/A"}% | ${new Date(finding.timestamp).toLocaleString()}</div>
    </div>`;
  }

  /**
   * Build a proof-of-concept snippet for a finding.
   * This produces a reproducible curl command or browser reproduction step.
   */
  function buildProofSnippet(finding) {
    if (!finding.url && !finding.evidence) return null;

    const evidence = finding.evidence || "";
    const category = finding.category || "";
    const url = finding.url || "";

    // Extract payload from evidence
    const payloadMatch = evidence.match(/Payload:\s*(.+?)(?:\n|$)/i);
    const paramMatch = evidence.match(/Parameter:\s*(\S+)/i);
    const payload = payloadMatch ? payloadMatch[1].trim() : null;
    const param = paramMatch ? paramMatch[1].trim() : null;

    // Build appropriate PoC based on vulnerability type
    if (category.includes("XSS") && param && payload) {
      const pocUrl = buildPocUrl(url, param, payload);
      return `# Reflected XSS Proof of Concept\n# Open this URL in a browser to trigger:\n\ncurl -v "${escapeHtml(pocUrl)}"\n\n# Browser: Navigate to the URL above.\n# Expected: Injected markup renders in page context.`;
    }

    if (category.includes("SQL Injection") && param && payload) {
      const pocUrl = buildPocUrl(url, param, payload);
      return `# SQL Injection Proof of Concept\n\ncurl -v "${escapeHtml(pocUrl)}"\n\n# Expected: Database error message in response body\n# indicating unescaped SQL metacharacters reach the query.`;
    }

    if (category.includes("Command Injection") && param && payload) {
      const pocUrl = buildPocUrl(url, param, payload);
      return `# OS Command Injection Proof of Concept\n\ncurl -v "${escapeHtml(pocUrl)}"\n\n# Expected: Response delay or command output visible,\n# confirming shell command execution.`;
    }

    if (category.includes("SSTI") && param && payload) {
      const pocUrl = buildPocUrl(url, param, payload);
      return `# Server-Side Template Injection Proof of Concept\n\ncurl -v "${escapeHtml(pocUrl)}"\n\n# Expected: Mathematical expression evaluated server-side.\n# Response contains computed result (not the raw expression).`;
    }

    if (category.includes("SSRF") && param && payload) {
      const pocUrl = buildPocUrl(url, param, payload);
      return `# SSRF Proof of Concept\n\ncurl -v "${escapeHtml(pocUrl)}"\n\n# Expected: Internal/metadata content in response body,\n# confirming server-side fetch of the injected URL.`;
    }

    if (category.includes("Open Redirect") && param && payload) {
      const pocUrl = buildPocUrl(url, param, payload);
      return `# Open Redirect Proof of Concept\n\ncurl -v -D - "${escapeHtml(pocUrl)}"\n\n# Expected: HTTP 30x redirect with Location header\n# pointing to the attacker-controlled domain.`;
    }

    if (category.includes("CRLF") && param) {
      return `# CRLF / Header Injection Proof of Concept\n\ncurl -v -D - "${escapeHtml(url)}?${escapeHtml(param)}=value%0d%0aX-Injected:%20true"\n\n# Expected: Custom "X-Injected" header appears in\n# the HTTP response headers.`;
    }

    if (category.includes("CORS")) {
      return `# CORS Misconfiguration Proof of Concept\n\ncurl -v -H "Origin: https://evil.example.com" "${escapeHtml(url)}"\n\n# Expected: Access-Control-Allow-Origin reflects the\n# attacker origin, enabling cross-origin data theft.`;
    }

    if (category.includes("JWT") && evidence.includes("none")) {
      return `# JWT None Algorithm Proof of Concept\n# Decode the token, change alg to "none", remove signature:\n\n# Original: eyJ... (3 parts)\n# Forged:   eyJ...(header with alg:none).eyJ...(payload).\n\n# Send forged token in Authorization header:\ncurl -v -H "Authorization: Bearer <forged_token>" "${escapeHtml(url)}"`;
    }

    if (category.includes("NoSQL") && param) {
      return `# NoSQL Injection Proof of Concept\n\ncurl -v "${escapeHtml(url)}?${escapeHtml(param)}[$ne]="\n\n# Expected: Different/expanded response compared to normal,\n# indicating MongoDB operator injection.`;
    }

    if (category.includes("XXE")) {
      return `# XXE Proof of Concept\n\ncurl -v -X POST -H "Content-Type: application/xml" \\\n  -d '<?xml version="1.0"?><!DOCTYPE f [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>' \\\n  "${escapeHtml(url)}"\n\n# Expected: File contents in response body.`;
    }

    if (category.includes("Smuggling")) {
      return `# HTTP Request Smuggling Detection\n# Timing-based detection confirmed desync between\n# front-end and back-end HTTP parsers.\n\n# A crafted CL/TE mismatch caused measurable response delay,\n# confirmed with multiple attempts against baseline.`;
    }

    if (category.includes("HTML Injection")) {
      const pocUrl = param ? buildPocUrl(url, param, payload || '<b>INJECTED</b>') : url;
      return `# HTML Injection Proof of Concept\n\ncurl -v "${escapeHtml(pocUrl)}"\n\n# Expected: Injected HTML tags render in the page body\n# without encoding. Enables phishing attacks via fake\n# login forms, warnings, or misleading content.`;
    }

    if (category.includes("URL Path Injection") || category.includes("Path Injection")) {
      const segmentMatch = evidence.match(/Test URL:\s*(.+?)(?:\n|$)/i);
      const testUrl = segmentMatch ? segmentMatch[1].trim() : url;
      return `# URL Path Injection Proof of Concept\n\ncurl -v "${escapeHtml(testUrl)}"\n\n# Expected: The injected path segment is reflected\n# in the response body without proper encoding.\n# This can enable content spoofing or XSS depending\n# on the reflection context.`;
    }

    if (category.includes("DOM-Based XSS") || category.includes("DOM XSS")) {
      const sourceMatch = evidence.match(/Source:\s*(.+?)(?:\n|$)/i);
      const testUrlMatch = evidence.match(/Test URL:\s*(.+?)(?:\n|$)/i);
      const source = sourceMatch ? sourceMatch[1].trim() : "URL parameter";
      const testUrl = testUrlMatch ? testUrlMatch[1].trim() : url;
      return `# DOM-Based XSS Proof of Concept\n\n# Open in browser (requires JavaScript execution):\n${escapeHtml(testUrl)}\n\n# Source: ${escapeHtml(source)}\n# The payload flows from the URL into a JavaScript sink\n# (innerHTML, eval, document.write, etc.) without sanitization.\n\n# To verify:\n# 1. Open the URL in a browser\n# 2. Open DevTools Console\n# 3. Check for injected content in the DOM`;
    }

    // Hardcoded secrets in JavaScript
    if (category.includes("Hardcoded Secret") || category.includes("Secret")) {
      const valueMatch = evidence.match(/Value:\s*(.+?)(?:\n|$)/i);
      const contextMatch = evidence.match(/Context:\s*(.+?)(?:\n|$)/i);
      const secretValue = valueMatch ? valueMatch[1].trim() : "";
      const context = contextMatch ? contextMatch[1].trim() : "";
      return `# Hardcoded Secret in Client-Side JavaScript\n# Source: ${escapeHtml(url)}\n\n# Location in file:\n${escapeHtml(context || evidence)}\n\n# Reproduction:\n# 1. Open browser DevTools (F12)\n# 2. Go to Sources/Debugger tab\n# 3. Open the JavaScript file: ${escapeHtml(url)}\n# 4. Search for: ${escapeHtml(secretValue.substring(0, 40))}\n\n# Risk: Secrets in client-side code are visible to any user.\n# Attackers can extract and abuse these credentials.`;
    }

    // Dangerous JS sinks
    if (category.includes("Dangerous JS Sink") || category.includes("Sink")) {
      const sinkMatch = evidence.match(/Sink:\s*(.+?)(?:\n|$)/i);
      const lineMatch = evidence.match(/Line:\s*(\d+)/i);
      const contextMatch = evidence.match(/Context:\s*(.+?)(?:\n|$)/i);
      const sink = sinkMatch ? sinkMatch[1].trim() : finding.title;
      const line = lineMatch ? lineMatch[1] : "?";
      const context = contextMatch ? contextMatch[1].trim() : "";
      return `# Dangerous JavaScript Sink Detected\n# Source: ${escapeHtml(url)}\n# Line: ${line}\n\n# Code context:\n${escapeHtml(context || evidence)}\n\n# Reproduction:\n# 1. Open browser DevTools (F12) → Sources/Debugger\n# 2. Open: ${escapeHtml(url)}\n# 3. Navigate to line ${line}\n# 4. Look for: ${escapeHtml(sink)}\n\n# Risk: If user-controllable input (URL params, postMessage,\n# document.referrer, etc.) reaches this sink without\n# sanitization, it enables DOM-based XSS.`;
    }

    // Internal endpoint disclosure
    if (category.includes("Internal Endpoint") || category.includes("Endpoint Disclosure")) {
      const endpointMatch = evidence.match(/Endpoint:\s*(.+?)(?:\n|$)/i);
      const endpoint = endpointMatch ? endpointMatch[1].trim() : "";
      return `# Internal Endpoint Disclosed in Client-Side JavaScript\n# Found in: ${escapeHtml(url)}\n\n# Endpoint: ${escapeHtml(endpoint)}\n\n# Reproduction:\n# 1. Open DevTools (F12) → Sources\n# 2. Open: ${escapeHtml(url)}\n# 3. Search for: ${escapeHtml(endpoint)}\n\n# Risk: Internal/development endpoints exposed in client code\n# may be directly accessible or reveal architecture details.`;
    }

    // Generic proof with the URL
    if (payload && param) {
      const pocUrl = buildPocUrl(url, param, payload);
      return `# Proof of Concept\n\ncurl -v "${escapeHtml(pocUrl)}"`;
    }

    return null;
  }

  function buildPocUrl(baseUrl, param, payload) {
    try {
      const url = new URL(baseUrl);
      url.searchParams.set(param, payload);
      return url.toString();
    } catch (e) {
      return `${baseUrl}?${param}=${encodeURIComponent(payload)}`;
    }
  }

  function computeSummary(findings) {
    const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: findings.length };
    findings.forEach((f) => { if (summary[f.severity] !== undefined) summary[f.severity]++; });

    const weightedScore = (summary.critical * 10 + summary.high * 7 + summary.medium * 4 + summary.low * 2) / Math.max(summary.total, 1);
    summary.riskScore = Math.min(10, Math.round(weightedScore * 10) / 10);
    summary.riskRating = summary.riskScore >= 8 ? "Critical" : summary.riskScore >= 6 ? "High" : summary.riskScore >= 4 ? "Medium" : summary.riskScore >= 2 ? "Low" : "Informational";

    return summary;
  }

  function groupByCategory(findings) {
    const grouped = {};
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

    // Sort findings by severity first
    const sorted = [...findings].sort((a, b) => (severityOrder[a.severity] || 4) - (severityOrder[b.severity] || 4));

    sorted.forEach((f) => {
      const cat = f.category || "Other";
      if (!grouped[cat]) grouped[cat] = [];
      grouped[cat].push(f);
    });

    return grouped;
  }

  function getRemediation(category) {
    for (const [key, value] of Object.entries(REMEDIATION)) {
      if (category.includes(key) || key.includes(category)) return value;
    }
    return REMEDIATION[category] || null;
  }

  function getReportCSS() {
    return `
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #fff; color: #1a1a2e; line-height: 1.6; }
.report { max-width: 900px; margin: 0 auto; padding: 40px; }
.report-header { margin-bottom: 40px; border-bottom: 3px solid #e94560; padding-bottom: 20px; }
.report-header h1 { font-size: 28px; color: #1a1a2e; }
.meta { margin-top: 10px; font-size: 14px; color: #555; }
.meta p { margin: 4px 0; }
.executive-summary { margin-bottom: 40px; }
.executive-summary h2 { font-size: 20px; margin-bottom: 12px; color: #1a1a2e; }
.risk-summary { display: flex; gap: 12px; margin: 20px 0; }
.risk-item { text-align: center; padding: 12px 16px; border-radius: 8px; flex: 1; }
.risk-item.critical { background: #e9456020; } .risk-item.high { background: #ff6b3520; }
.risk-item.medium { background: #ffc10720; } .risk-item.low { background: #64b5f620; }
.risk-item.info { background: #a0a0a020; }
.risk-item .count { display: block; font-size: 24px; font-weight: 700; }
.risk-item .label { font-size: 12px; text-transform: uppercase; color: #555; }
.urgent { color: #e94560; font-weight: 600; margin-top: 10px; }
.findings-section h2 { font-size: 20px; margin-bottom: 16px; }
.category-group { margin-bottom: 30px; }
.category-group h3 { font-size: 16px; color: #333; margin-bottom: 12px; padding-bottom: 6px; border-bottom: 1px solid #eee; }
.finding { border-left: 4px solid; padding: 12px 16px; margin-bottom: 12px; background: #f9f9f9; border-radius: 0 6px 6px 0; }
.finding-header { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
.severity-badge { padding: 2px 8px; border-radius: 3px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
.finding-desc { font-size: 13px; color: #555; margin-bottom: 6px; }
.finding-url { font-size: 12px; color: #666; margin-bottom: 6px; word-break: break-all; }
.evidence { background: #1a1a2e; color: #e0e0e0; padding: 10px; border-radius: 4px; font-size: 11px; overflow-x: auto; white-space: pre-wrap; margin: 8px 0; }
.proof-section { margin: 10px 0; }
.proof-section strong { font-size: 12px; color: #e94560; }
.evidence-section { margin: 10px 0; }
.evidence-section strong { font-size: 12px; color: #555; }
.finding-meta { font-size: 11px; color: #999; }
.remediation { background: #e8f5e9; padding: 10px 14px; border-radius: 6px; font-size: 13px; margin-top: 10px; }
.methodology { margin: 40px 0; } .methodology h2 { font-size: 20px; margin-bottom: 12px; }
.methodology ul { padding-left: 20px; font-size: 14px; }
.methodology li { margin-bottom: 6px; }
.report-footer { margin-top: 40px; padding-top: 20px; border-top: 1px solid #ddd; font-size: 12px; color: #999; text-align: center; }
@media print { body { font-size: 11px; } .report { padding: 20px; } .finding { page-break-inside: avoid; } }`;
  }

  function escapeHtml(str) {
    return (str || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  return { generateHTML, computeSummary, groupByCategory, REMEDIATION, SEVERITY_CONFIG };
})();
