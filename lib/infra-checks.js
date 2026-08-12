/**
 * Reticle - Infrastructure Security Checks
 * TLS configuration, security.txt, error handling analysis.
 *
 * NIST/CWE severity alignment:
 * - Weak TLS (TLS 1.0/1.1): Medium (CWE-326, CVSS ~5.3) - inadequate encryption
 * - Information disclosure via errors: Low-Medium (CWE-209, CVSS ~5.3)
 * - Missing security.txt: Info (not a vulnerability, best practice)
 */

const InfraChecks = (() => {
  let _running = false;
  let _aborted = false;

  const WELL_KNOWN_PATHS = [
    { path: "/.well-known/security.txt", name: "security.txt", type: "security-contact" },
    { path: "/security.txt", name: "security.txt (root)", type: "security-contact" },
    { path: "/humans.txt", name: "humans.txt", type: "info" },
    { path: "/.well-known/change-password", name: "change-password URL", type: "auth" },
    { path: "/.well-known/openid-configuration", name: "OpenID config", type: "auth" },
  ];

  const ERROR_TRIGGERS = [
    { url: "/reticle_nonexistent_page_404", expectedStatus: 404, name: "404 Not Found" },
    { url: "/%00", expectedStatus: 400, name: "Null byte (400)" },
    { url: "/a".repeat(5000), expectedStatus: 414, name: "URI too long" },
    { url: "/test?a=" + "x".repeat(10000), expectedStatus: 400, name: "Parameter overflow" },
  ];

  // Patterns that indicate information disclosure in error responses
  const DISCLOSURE_PATTERNS = [
    { pattern: /stack.?trace|at\s+\w+\.\w+\(|at\s+\/\w+/, name: "Stack trace", severity: "medium", cwe: "CWE-209" },
    { pattern: /\/(?:home|var|usr|opt|etc)\/\w+\//, name: "Server file path", severity: "low", cwe: "CWE-209" },
    { pattern: /[A-Z]:\\(?:Users|Windows|inetpub)\\/, name: "Windows file path", severity: "low", cwe: "CWE-209" },
    { pattern: /(?:PHP|Java|Python|Ruby|Node\.js)\s+[\d.]+/, name: "Language version", severity: "low", cwe: "CWE-200" },
    { pattern: /(?:Apache|Nginx|IIS|Tomcat|Express)\s*\/?\s*[\d.]+/, name: "Server version in body", severity: "low", cwe: "CWE-200" },
    { pattern: /database.*?error|SQL.*?syntax|ORA-\d{5}|SQLSTATE/, name: "Database error", severity: "medium", cwe: "CWE-209" },
    { pattern: /DEBUG\s*=\s*True|DJANGO_SETTINGS|WEB_DEBUG/i, name: "Debug mode enabled", severity: "medium", cwe: "CWE-489" },
    { pattern: /(?:secret|password|api.?key|token)\s*[:=]\s*["'][^"']{4,}/i, name: "Credentials in error", severity: "high", cwe: "CWE-532" },
  ];

  /**
   * Check well-known paths and security.txt.
   */
  async function checkWellKnown(origin) {
    _running = true;
    _aborted = false;

    const results = { origin, found: [], findings: [] };

    for (const entry of WELL_KNOWN_PATHS) {
      if (_aborted) break;

      try {
        const resp = await fetch(origin + entry.path, {
          signal: AbortSignal.timeout(5000),
          credentials: "include",
        });

        if (resp.status === 200) {
          const body = await resp.text();
          results.found.push({ path: entry.path, name: entry.name, type: entry.type, size: body.length });

          // security.txt is informational (good practice, not a vuln)
          if (entry.type === "security-contact") {
            results.findings.push({
              severity: "info",
              category: "Security Configuration",
              title: `${entry.name} found`,
              description: `The site has a security.txt file indicating a security contact and vulnerability disclosure policy.`,
              url: origin + entry.path,
              evidence: `Path: ${entry.path}\nSize: ${body.length} bytes`,
              module: "infra-checks",
            });
          }

          // OpenID config exposes auth infrastructure
          if (entry.type === "auth" && entry.name.includes("OpenID")) {
            results.findings.push({
              severity: "info",
              category: "Authentication Infrastructure",
              title: "OpenID Connect configuration exposed",
              description: "The OpenID Connect discovery endpoint is accessible, revealing authorization server details.",
              url: origin + entry.path,
              evidence: `Endpoint: ${entry.path}`,
              module: "infra-checks",
            });
          }
        }
      } catch (e) {}

      await sleep(200);
    }

    _running = false;
    return results;
  }

  /**
   * Test error handling by triggering various HTTP errors and analyzing responses.
   */
  async function testErrorHandling(origin) {
    _running = true;
    _aborted = false;

    const results = { origin, disclosures: [], findings: [] };

    for (const trigger of ERROR_TRIGGERS) {
      if (_aborted) break;

      try {
        const url = origin + trigger.url;
        const resp = await fetch(url, {
          credentials: "include",
          signal: AbortSignal.timeout(8000),
        });
        const body = await resp.text();

        // Check for information disclosure in error response
        for (const disclosure of DISCLOSURE_PATTERNS) {
          if (disclosure.pattern.test(body)) {
            const match = body.match(disclosure.pattern);
            results.disclosures.push({
              trigger: trigger.name,
              type: disclosure.name,
              sample: match ? match[0].substring(0, 100) : "",
            });
          }
        }
      } catch (e) {}

      await sleep(200);
    }

    // Deduplicate by type
    const uniqueTypes = [...new Set(results.disclosures.map((d) => d.type))];
    for (const type of uniqueTypes) {
      const examples = results.disclosures.filter((d) => d.type === type);
      const disclosure = DISCLOSURE_PATTERNS.find((p) => p.name === type);
      results.findings.push({
        severity: disclosure ? disclosure.severity : "low",
        category: "Information Disclosure in Errors",
        title: `${type} exposed in error response`,
        description: `Error responses contain ${type.toLowerCase()} information that could aid an attacker in understanding the application's internals. ${disclosure ? disclosure.cwe : "CWE-209"}`,
        url: origin,
        evidence: `Triggers: ${examples.map((e) => e.trigger).join(", ")}\nSample: ${examples[0].sample}`,
        module: "infra-checks",
      });
    }

    _running = false;
    return results;
  }

  /**
   * Basic TLS check - verify the connection uses HTTPS and test for common issues.
   * (Full cipher suite testing requires native APIs not available in extensions)
   */
  async function checkTLS(origin) {
    const results = { origin, findings: [] };

    // Check if HTTP redirects to HTTPS
    if (origin.startsWith("https://")) {
      const httpOrigin = origin.replace("https://", "http://");
      try {
        const resp = await fetch(httpOrigin, { redirect: "manual", signal: AbortSignal.timeout(5000) });
        if (resp.status >= 200 && resp.status < 400 && resp.status !== 301 && resp.status !== 308) {
          results.findings.push({
            severity: "medium", // CWE-319
            category: "Transport Security",
            title: "HTTP does not redirect to HTTPS",
            description: "The HTTP version of the site does not redirect to HTTPS with a permanent (301/308) redirect. Users may inadvertently use an unencrypted connection.",
            url: httpOrigin,
            evidence: `HTTP ${httpOrigin} returned status ${resp.status} instead of 301/308 redirect to HTTPS`,
            module: "infra-checks",
          });
        }
      } catch (e) {}
    }

    return results;
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { checkWellKnown, testErrorHandling, checkTLS, isRunning, abort };
})();
