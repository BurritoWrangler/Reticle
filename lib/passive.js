/**
 * Reticle - Passive Reconnaissance Module
 * Analyzes responses and headers without sending additional requests.
 * Fully non-intrusive - only inspects data already flowing through the browser.
 */

const PassiveRecon = (() => {
  let _enabled = true;
  let _checkedUrls = new Set();

  const SECURITY_HEADERS = [
    { name: "strict-transport-security", severity: "medium", missing: "Missing HSTS header" },
    { name: "x-content-type-options", severity: "low", missing: "Missing X-Content-Type-Options header" },
    { name: "x-frame-options", severity: "medium", missing: "Missing X-Frame-Options header" },
    { name: "content-security-policy", severity: "medium", missing: "Missing Content-Security-Policy header" },
    { name: "x-xss-protection", severity: "low", missing: "Missing X-XSS-Protection header" },
    { name: "referrer-policy", severity: "low", missing: "Missing Referrer-Policy header" },
    { name: "permissions-policy", severity: "low", missing: "Missing Permissions-Policy header" },
  ];

  const INFORMATION_DISCLOSURE_HEADERS = [
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
  ];

  const INTERESTING_COOKIES_FLAGS = ["httponly", "secure", "samesite"];

  function setEnabled(enabled) {
    _enabled = enabled;
  }

  function isEnabled() {
    return _enabled;
  }

  function reset() {
    _checkedUrls.clear();
  }

  /**
   * Analyze response headers from a webRequest event.
   * Called by background.js on each completed in-scope request.
   */
  function analyzeHeaders(details) {
    if (!_enabled) return [];
    const findings = [];

    const url = details.url;
    const responseHeaders = details.responseHeaders || [];
    const headerMap = {};
    responseHeaders.forEach((h) => {
      headerMap[h.name.toLowerCase()] = h.value;
    });

    // Only check security headers once per origin
    const origin = new URL(url).origin;
    if (!_checkedUrls.has(origin)) {
      _checkedUrls.add(origin);

      // Check for missing security headers
      for (const check of SECURITY_HEADERS) {
        if (!headerMap[check.name]) {
          findings.push({
            severity: check.severity,
            category: "Missing Security Header",
            title: check.missing,
            description: `The response from ${origin} does not include the ${check.name} header.`,
            url: url,
            evidence: `Response headers do not contain: ${check.name}`,
            module: "passive",
          });
        }
      }

      // Check for information disclosure
      for (const header of INFORMATION_DISCLOSURE_HEADERS) {
        if (headerMap[header]) {
          findings.push({
            severity: "info",
            category: "Information Disclosure",
            title: `Server technology disclosed via ${header} header`,
            description: `The ${header} header reveals server technology information.`,
            url: url,
            evidence: `${header}: ${headerMap[header]}`,
            module: "passive",
          });
        }
      }
    }

    // Check for insecure cookies
    if (headerMap["set-cookie"]) {
      const cookieHeader = headerMap["set-cookie"].toLowerCase();
      if (!cookieHeader.includes("httponly")) {
        findings.push({
          severity: "low",
          category: "Cookie Security",
          title: "Cookie set without HttpOnly flag",
          description: "A cookie is being set without the HttpOnly flag, making it accessible to JavaScript.",
          url: url,
          evidence: `Set-Cookie: ${headerMap["set-cookie"].substring(0, 100)}`,
          module: "passive",
        });
      }
      if (!cookieHeader.includes("secure") && new URL(url).protocol === "https:") {
        findings.push({
          severity: "low",
          category: "Cookie Security",
          title: "Cookie set without Secure flag on HTTPS",
          description: "A cookie is being set over HTTPS without the Secure flag.",
          url: url,
          evidence: `Set-Cookie: ${headerMap["set-cookie"].substring(0, 100)}`,
          module: "passive",
        });
      }
      if (!cookieHeader.includes("samesite")) {
        findings.push({
          severity: "low",
          category: "Cookie Security",
          title: "Cookie set without SameSite attribute",
          description: "A cookie is being set without the SameSite attribute, potentially vulnerable to CSRF.",
          url: url,
          evidence: `Set-Cookie: ${headerMap["set-cookie"].substring(0, 100)}`,
          module: "passive",
        });
      }
    }

    // Check for mixed content indicators
    if (headerMap["content-type"] && headerMap["content-type"].includes("text/html")) {
      // Flag if an HTML page is served over HTTP
      if (new URL(url).protocol === "http:") {
        findings.push({
          severity: "medium",
          category: "Transport Security",
          title: "Page served over unencrypted HTTP",
          description: "This page is being served without TLS encryption.",
          url: url,
          evidence: `Protocol: HTTP (unencrypted)`,
          module: "passive",
        });
      }
    }

    // Detect CORS misconfigurations
    if (headerMap["access-control-allow-origin"] === "*") {
      findings.push({
        severity: "medium",
        category: "CORS Misconfiguration",
        title: "Wildcard CORS policy detected",
        description: "The server allows requests from any origin, which may be overly permissive.",
        url: url,
        evidence: `Access-Control-Allow-Origin: *`,
        module: "passive",
      });
    }

    return findings;
  }

  /**
   * Analyze page content returned by content script.
   */
  function analyzePageContent(data) {
    if (!_enabled) return [];
    const findings = [];

    // Check for forms without CSRF tokens
    if (data.forms) {
      data.forms.forEach((form) => {
        if (form.method && form.method.toLowerCase() === "post") {
          const hasToken = form.fields.some(
            (f) =>
              f.name &&
              (f.name.toLowerCase().includes("csrf") ||
                f.name.toLowerCase().includes("token") ||
                f.name.toLowerCase().includes("_token") ||
                f.name === "__RequestVerificationToken")
          );
          if (!hasToken) {
            findings.push({
              severity: "medium",
              category: "CSRF",
              title: "POST form without apparent CSRF token",
              description: `A form submitting via POST to ${form.action || "self"} has no visible CSRF token field.`,
              url: data.url,
              evidence: `Form action: ${form.action || "(self)"}, method: POST, fields: ${form.fields.map((f) => f.name).join(", ")}`,
              module: "passive",
            });
          }
        }
      });
    }

    // Check for password fields on HTTP pages
    if (data.url && data.url.startsWith("http:") && data.forms) {
      const hasPasswordField = data.forms.some((f) =>
        f.fields.some((field) => field.type === "password")
      );
      if (hasPasswordField) {
        findings.push({
          severity: "high",
          category: "Transport Security",
          title: "Password field on unencrypted page",
          description: "A password input is present on a page served over HTTP.",
          url: data.url,
          evidence: "Password input detected on HTTP page",
          module: "passive",
        });
      }
    }

    // Check for sensitive comments in HTML
    if (data.comments && data.comments.length > 0) {
      const sensitivePatterns = [
        /password/i, /secret/i, /api[_-]?key/i, /todo/i, /fixme/i, /hack/i,
        /bug/i, /credential/i, /internal/i, /admin/i, /debug/i,
      ];
      data.comments.forEach((comment) => {
        for (const pattern of sensitivePatterns) {
          if (pattern.test(comment)) {
            findings.push({
              severity: "info",
              category: "Information Disclosure",
              title: "Potentially sensitive HTML comment found",
              description: "An HTML comment contains keywords that may reveal internal information.",
              url: data.url,
              evidence: `Comment: ${comment.substring(0, 200)}`,
              module: "passive",
            });
            break;
          }
        }
      });
    }

    return findings;
  }

  return {
    setEnabled,
    isEnabled,
    reset,
    analyzeHeaders,
    analyzePageContent,
  };
})();
