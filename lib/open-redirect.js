/**
 * Reticle - Open Redirect Detection Module
 * Tests parameters for unvalidated redirects to external domains.
 * These chain with phishing, OAuth token theft, and SSRF.
 */

const OpenRedirect = (() => {
  let _running = false;
  let _aborted = false;

  const EXTERNAL_DOMAIN = "evil.rctl-test.example";

  // Redirect payloads with various bypass techniques
  const PAYLOADS = [
    // Direct external URLs
    { payload: `https://${EXTERNAL_DOMAIN}/`, name: "Direct HTTPS" },
    { payload: `http://${EXTERNAL_DOMAIN}/`, name: "Direct HTTP" },
    { payload: `//${EXTERNAL_DOMAIN}/`, name: "Protocol-relative" },

    // Bypass attempts
    { payload: `https://${EXTERNAL_DOMAIN}%00.target.com/`, name: "Null byte in hostname" },
    { payload: `https://target.com@${EXTERNAL_DOMAIN}/`, name: "Auth section bypass" },
    { payload: `https://target.com.${EXTERNAL_DOMAIN}/`, name: "Subdomain confusion" },
    { payload: `\\/\\/${EXTERNAL_DOMAIN}/`, name: "Backslash bypass" },
    { payload: `/%2f/${EXTERNAL_DOMAIN}/`, name: "URL-encoded slash" },
    { payload: `/%09/${EXTERNAL_DOMAIN}/`, name: "Tab character" },
    { payload: `/\\${EXTERNAL_DOMAIN}/`, name: "Backslash prefix" },
    { payload: `https:${EXTERNAL_DOMAIN}/`, name: "Missing slashes" },
    { payload: `.${EXTERNAL_DOMAIN}/`, name: "Dot prefix" },
    { payload: `////${EXTERNAL_DOMAIN}/`, name: "Multiple slashes" },
    { payload: `https://${EXTERNAL_DOMAIN}\\@target.com/`, name: "Backslash auth" },
    { payload: `java%09script:alert(1)`, name: "JavaScript protocol (tab)" },
    { payload: `javascript:alert(1)`, name: "JavaScript protocol" },
    { payload: `data:text/html,<script>alert(1)</script>`, name: "Data URI" },

    // Path-based redirects
    { payload: `https://${EXTERNAL_DOMAIN}/path`, name: "External with path" },
    { payload: `//example.com/%2f%2f${EXTERNAL_DOMAIN}/`, name: "Double-encoded path" },
  ];

  // Parameter names that commonly handle redirects
  const REDIRECT_PARAMS = [
    "redirect", "redirect_uri", "redirect_url", "return", "return_to",
    "returnUrl", "returnTo", "next", "url", "target", "dest",
    "destination", "redir", "redirect_to", "continue", "forward",
    "goto", "go", "out", "view", "ref", "callback", "path",
    "login_redirect", "logout_redirect", "success_url", "error_url",
  ];

  /**
   * Test a parameter for open redirect.
   */
  async function testParameter(baseUrl, paramName, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      parameter: paramName,
      url: baseUrl,
      vulnerable: false,
      findings: [],
      tests: [],
    };

    for (const entry of PAYLOADS) {
      if (_aborted) break;

      const url = new URL(baseUrl);
      url.searchParams.set(paramName, entry.payload);

      try {
        const resp = await fetch(url.toString(), {
          credentials: "include",
          redirect: "manual", // Don't follow redirects - we want to see them
          signal: AbortSignal.timeout(8000),
        });

        const test = {
          payload: entry.payload,
          name: entry.name,
          statusCode: resp.status,
          redirected: false,
          location: null,
        };

        // Check for redirect response
        if (resp.status >= 300 && resp.status < 400) {
          const location = resp.headers.get("location") || "";
          test.location = location;

          // Check if redirect goes to our external domain
          if (location.includes(EXTERNAL_DOMAIN) ||
              location.includes("evil") ||
              location.includes("javascript:") ||
              location.includes("data:")) {
            test.redirected = true;
            results.vulnerable = true;
            results.findings.push({
              severity: "medium",
              category: "Open Redirect",
              title: `Open redirect in parameter: ${paramName}`,
              description: `The application redirects to an attacker-controlled URL when injected into the ${paramName} parameter.`,
              url: baseUrl,
              evidence: `Parameter: ${paramName}\nPayload: ${entry.payload}\nTechnique: ${entry.name}\nRedirect Location: ${location}`,
              module: "open-redirect",
            });
          }
        }

        // Also check meta-refresh and JS redirects in body
        if (resp.status === 200) {
          const body = await resp.text();
          if (body.includes(EXTERNAL_DOMAIN) || body.includes("javascript:alert")) {
            // Check for meta refresh
            if (/meta.*http-equiv.*refresh.*url/i.test(body) && body.includes(EXTERNAL_DOMAIN)) {
              test.redirected = true;
              results.vulnerable = true;
              results.findings.push({
                severity: "medium",
                category: "Open Redirect (Meta Refresh)",
                title: `Meta-refresh redirect in parameter: ${paramName}`,
                description: `The application includes a meta-refresh tag that redirects to the injected URL.`,
                url: baseUrl,
                evidence: `Parameter: ${paramName}\nPayload: ${entry.payload}\nTechnique: ${entry.name} (via meta refresh)`,
                module: "open-redirect",
              });
            }

            // Check for window.location assignments
            if (/(?:window\.)?location\s*[=.]\s*['"]?.*evil/i.test(body)) {
              test.redirected = true;
              results.vulnerable = true;
              results.findings.push({
                severity: "medium",
                category: "Open Redirect (JavaScript)",
                title: `JS-based redirect in parameter: ${paramName}`,
                description: `The application uses JavaScript to redirect to the injected URL.`,
                url: baseUrl,
                evidence: `Parameter: ${paramName}\nPayload: ${entry.payload}\nTechnique: ${entry.name} (via JavaScript)`,
                module: "open-redirect",
              });
            }
          }
        }

        results.tests.push(test);
        if (results.vulnerable && !options.exhaustive) break;

      } catch (e) {}
      await sleep(150);
    }

    _running = false;
    return results;
  }

  /**
   * Auto-detect redirect parameters in a URL and test them.
   */
  async function autoDetect(url) {
    const urlObj = new URL(url);
    const candidates = [];

    urlObj.searchParams.forEach((value, key) => {
      if (REDIRECT_PARAMS.includes(key.toLowerCase())) {
        candidates.push(key);
      }
      // Also check if value looks like a URL/path
      if (value.startsWith("http") || value.startsWith("/")) {
        candidates.push(key);
      }
    });

    return [...new Set(candidates)];
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { testParameter, autoDetect, isRunning, abort, REDIRECT_PARAMS };
})();
