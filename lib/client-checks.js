/**
 * Reticle - Client-Side Security Checks
 * SRI verification, CSP analysis, clickjacking protection, source map detection,
 * and sensitive data in URL detection.
 *
 * NIST/CWE severity alignment:
 * - Missing SRI: Medium (CWE-353, CVSS ~5.3) - supply chain risk
 * - CSP weaknesses: Varies (CWE-693) - defense-in-depth bypass
 * - Clickjacking: Medium (CWE-1021, CVSS ~4.7) - UI redress
 * - Source map exposure: Low (CWE-540, CVSS ~5.3) - source code disclosure
 * - Sensitive data in URL: Medium (CWE-598, CVSS ~5.3) - credential exposure
 */

const ClientChecks = (() => {

  /**
   * Check for Subresource Integrity (SRI) on external scripts/styles.
   */
  function checkSRI(pageData) {
    const findings = [];

    if (!pageData || !pageData.scripts) return findings;

    const externalScripts = pageData.scripts.external || [];
    const withoutSRI = [];

    // Check each external script for integrity attribute
    // (This needs data from content script which tracks integrity attrs)
    if (pageData.externalResourcesWithoutSRI) {
      for (const resource of pageData.externalResourcesWithoutSRI) {
        // Only flag third-party resources (different origin)
        try {
          const pageOrigin = new URL(pageData.url).origin;
          const resourceOrigin = new URL(resource.src).origin;
          if (resourceOrigin !== pageOrigin) {
            withoutSRI.push(resource);
          }
        } catch (e) {}
      }
    } else if (externalScripts.length > 0) {
      // Fallback: flag if we see CDN resources without knowing SRI status
      for (const src of externalScripts) {
        if (/cdn|cloudflare|unpkg|jsdelivr|cdnjs|googleapis/i.test(src)) {
          withoutSRI.push({ src, tag: "script" });
        }
      }
    }

    if (withoutSRI.length > 0) {
      findings.push({
        severity: "medium", // CWE-353, supply chain integrity
        category: "Missing Subresource Integrity (SRI)",
        title: `${withoutSRI.length} external resource(s) without integrity verification`,
        description: "External scripts/stylesheets are loaded from third-party CDNs without Subresource Integrity (SRI) attributes. If the CDN is compromised, malicious code could be injected into the application.",
        url: pageData.url,
        evidence: `Resources without SRI:\n${withoutSRI.slice(0, 5).map((r) => `  ${r.src || r}`).join("\n")}${withoutSRI.length > 5 ? `\n  ... and ${withoutSRI.length - 5} more` : ""}`,
        module: "client-checks",
      });
    }

    return findings;
  }

  /**
   * Analyze Content-Security-Policy header for weaknesses.
   */
  function analyzeCSP(cspHeader, url) {
    const findings = [];
    if (!cspHeader) {
      findings.push({
        severity: "medium", // CWE-693
        category: "Content Security Policy",
        title: "No Content-Security-Policy header",
        description: "The response does not include a Content-Security-Policy header. CSP is a critical defense-in-depth mechanism against XSS attacks.",
        url,
        evidence: "CSP header: absent",
        module: "client-checks",
      });
      return findings;
    }

    const directives = parseCSP(cspHeader);

    // Check for unsafe-inline in script-src
    if (hasUnsafe(directives, "script-src", "'unsafe-inline'")) {
      findings.push({
        severity: "medium", // Weakens XSS protection significantly
        category: "Content Security Policy",
        title: "CSP allows unsafe-inline scripts",
        description: "The script-src directive includes 'unsafe-inline', which negates most of CSP's XSS protection by allowing inline script execution.",
        url,
        evidence: `script-src: ${directives["script-src"] || directives["default-src"] || "not set"}`,
        module: "client-checks",
      });
    }

    // Check for unsafe-eval
    if (hasUnsafe(directives, "script-src", "'unsafe-eval'")) {
      findings.push({
        severity: "medium",
        category: "Content Security Policy",
        title: "CSP allows unsafe-eval",
        description: "The script-src directive includes 'unsafe-eval', permitting eval(), Function(), and similar dynamic code execution.",
        url,
        evidence: `script-src: ${directives["script-src"] || directives["default-src"] || "not set"}`,
        module: "client-checks",
      });
    }

    // Check for wildcard sources
    const wildcardDirectives = Object.entries(directives).filter(([k, v]) => v.includes("*") && !v.includes("*."));
    if (wildcardDirectives.length > 0) {
      findings.push({
        severity: "medium",
        category: "Content Security Policy",
        title: "CSP contains wildcard (*) source",
        description: "One or more CSP directives allow loading resources from any origin, effectively disabling that protection.",
        url,
        evidence: `Wildcard directives: ${wildcardDirectives.map(([k]) => k).join(", ")}`,
        module: "client-checks",
      });
    }

    // Check for missing object-src
    if (!directives["object-src"] && !directives["default-src"]) {
      findings.push({
        severity: "low",
        category: "Content Security Policy",
        title: "CSP missing object-src directive",
        description: "Without object-src restriction, Flash/Java applets could be used for XSS if an injection point exists.",
        url,
        evidence: "object-src: not specified, no default-src fallback",
        module: "client-checks",
      });
    }

    // Check for base-uri
    if (!directives["base-uri"]) {
      findings.push({
        severity: "low",
        category: "Content Security Policy",
        title: "CSP missing base-uri directive",
        description: "Without base-uri restriction, an attacker with HTML injection could change the base URL and hijack relative script URLs.",
        url,
        evidence: "base-uri: not specified",
        module: "client-checks",
      });
    }

    // Check for data: or blob: in script-src
    const scriptSrc = directives["script-src"] || directives["default-src"] || "";
    if (/data:|blob:/i.test(scriptSrc)) {
      findings.push({
        severity: "medium",
        category: "Content Security Policy",
        title: "CSP script-src allows data: or blob: URIs",
        description: "Allowing data: or blob: in script-src enables XSS bypass via data URIs or blob URLs.",
        url,
        evidence: `script-src includes: ${scriptSrc.match(/data:|blob:/gi).join(", ")}`,
        module: "client-checks",
      });
    }

    return findings;
  }

  /**
   * Test clickjacking protection by attempting to iframe the page.
   */
  async function testClickjacking(url) {
    const findings = [];

    try {
      const resp = await fetch(url, { credentials: "include", signal: AbortSignal.timeout(8000) });
      const xfo = resp.headers.get("x-frame-options");
      const csp = resp.headers.get("content-security-policy");

      let frameProtected = false;

      if (xfo) {
        const xfoLower = xfo.toLowerCase();
        if (xfoLower === "deny" || xfoLower === "sameorigin") {
          frameProtected = true;
        }
      }

      if (csp) {
        const directives = parseCSP(csp);
        if (directives["frame-ancestors"] && !directives["frame-ancestors"].includes("*")) {
          frameProtected = true;
        }
      }

      if (!frameProtected) {
        findings.push({
          severity: "medium", // CWE-1021, CVSS ~4.7
          category: "Clickjacking",
          title: "Page can be framed (no X-Frame-Options or frame-ancestors)",
          description: "The page does not set X-Frame-Options or CSP frame-ancestors, allowing it to be embedded in an attacker's page for UI redress attacks.",
          url,
          evidence: `X-Frame-Options: ${xfo || "absent"}\nCSP frame-ancestors: ${csp ? (parseCSP(csp)["frame-ancestors"] || "absent") : "no CSP"}`,
          module: "client-checks",
        });
      }
    } catch (e) {}

    return findings;
  }

  /**
   * Check if JavaScript source maps are publicly accessible.
   */
  async function checkSourceMaps(scriptUrls) {
    const findings = [];

    for (const scriptUrl of scriptUrls.slice(0, 10)) {
      try {
        // Check for .map file
        const mapUrl = scriptUrl + ".map";
        const resp = await fetch(mapUrl, { method: "HEAD", signal: AbortSignal.timeout(3000) });

        if (resp.status === 200) {
          const contentType = resp.headers.get("content-type") || "";
          if (contentType.includes("json") || contentType.includes("octet-stream") || resp.headers.get("content-length") > 100) {
            findings.push({
              severity: "low", // CWE-540
              category: "Source Map Exposure",
              title: "JavaScript source map publicly accessible",
              description: "The .map file for a JavaScript bundle is publicly accessible, exposing the original unminified source code including comments, variable names, and potentially sensitive logic.",
              url: mapUrl,
              evidence: `Source map: ${mapUrl}\nStatus: ${resp.status}\nContent-Type: ${contentType}`,
              module: "client-checks",
            });
          }
        }
      } catch (e) {}
    }

    // Also check for sourceMappingURL in script content
    // (This would be done via JS analysis module)

    return findings;
  }

  /**
   * Detect sensitive data in URLs (query parameters).
   */
  function checkSensitiveDataInUrl(url) {
    const findings = [];
    const SENSITIVE_PARAMS = [
      { pattern: /(?:^|&)(password|passwd|pwd|pass)=/i, name: "password" },
      { pattern: /(?:^|&)(token|access_token|auth_token|api_key|apikey)=/i, name: "authentication token" },
      { pattern: /(?:^|&)(secret|client_secret)=/i, name: "secret" },
      { pattern: /(?:^|&)(ssn|social_security)=/i, name: "SSN" },
      { pattern: /(?:^|&)(credit_card|cc_number|card_number)=/i, name: "credit card" },
      { pattern: /(?:^|&)(session_id|sessionid|jsessionid|phpsessid)=/i, name: "session ID" },
    ];

    try {
      const urlObj = new URL(url);
      const queryString = urlObj.search;

      for (const check of SENSITIVE_PARAMS) {
        if (check.pattern.test(queryString)) {
          findings.push({
            severity: "medium", // CWE-598, CVSS ~5.3
            category: "Sensitive Data in URL",
            title: `${check.name} transmitted in URL query string`,
            description: `The URL contains ${check.name} data in the query string. This is logged in browser history, server access logs, referrer headers, and potentially cached by proxies.`,
            url,
            evidence: `Parameter type: ${check.name}\nURL contains sensitive parameter in query string\nRisk: Logged in browser history, server logs, Referer header`,
            module: "client-checks",
          });
        }
      }
    } catch (e) {}

    return findings;
  }

  // ── Helpers ──

  function parseCSP(header) {
    const directives = {};
    header.split(";").forEach((d) => {
      const parts = d.trim().split(/\s+/);
      if (parts.length >= 1) {
        directives[parts[0]] = parts.slice(1).join(" ");
      }
    });
    return directives;
  }

  function hasUnsafe(directives, directive, value) {
    const src = directives[directive] || directives["default-src"] || "";
    return src.includes(value);
  }

  return { checkSRI, analyzeCSP, testClickjacking, checkSourceMaps, checkSensitiveDataInUrl, parseCSP };
})();
