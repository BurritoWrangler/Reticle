/**
 * Reticle - Advanced CORS Misconfiguration Testing
 * Goes beyond wildcard detection: tests reflected origins, null origin,
 * subdomain trust, credential leakage, and preflight bypass.
 */

const CORSDeepTest = (() => {
  let _running = false;
  let _aborted = false;

  /**
   * Test CORS configuration for a URL.
   */
  async function testEndpoint(url, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      url,
      vulnerable: false,
      findings: [],
      tests: [],
    };

    const targetOrigin = new URL(url).origin;
    const targetDomain = new URL(url).hostname;

    // Test cases
    const testCases = [
      {
        name: "Reflected Origin",
        origin: "https://evil.example.com",
        description: "Server reflects any origin in ACAO header",
        severity: "high",
      },
      {
        name: "Null Origin",
        origin: "null",
        description: "Server accepts null origin (exploitable via sandboxed iframes, data: URIs)",
        severity: "high",
      },
      {
        name: "Subdomain Trust",
        origin: `https://evil.${targetDomain}`,
        description: "Server trusts any subdomain (if attacker controls a subdomain, they get access)",
        severity: "medium",
      },
      {
        name: "Prefix Match Bypass",
        origin: `https://${targetDomain}.evil.com`,
        description: "Server checks if origin starts with trusted domain (bypassable)",
        severity: "high",
      },
      {
        name: "Suffix Match Bypass",
        origin: `https://evil${targetDomain}`,
        description: "Server checks if origin ends with domain (bypassable with similar domain)",
        severity: "medium",
      },
      {
        name: "HTTP Downgrade",
        origin: targetOrigin.replace("https:", "http:"),
        description: "Server trusts HTTP version of same origin (MITM exploitable)",
        severity: "medium",
      },
      {
        name: "Different Port",
        origin: `${targetOrigin.split(":").slice(0, 2).join(":")}:8080`,
        description: "Server trusts different ports on same host",
        severity: "low",
      },
      {
        name: "Backslash Bypass",
        origin: `https://evil.com\\${targetDomain}`,
        description: "Backslash in origin (parser confusion)",
        severity: "medium",
      },
      {
        name: "Underscore Subdomain",
        origin: `https://${targetDomain}_.evil.com`,
        description: "Underscore after domain name bypass",
        severity: "medium",
      },
    ];

    for (const test of testCases) {
      if (_aborted) break;

      const result = await sendCORSRequest(url, test.origin);
      const testResult = {
        name: test.name,
        origin: test.origin,
        acao: result.acao,
        acac: result.acac,
        vulnerable: false,
      };

      if (result.acao) {
        const acaoLower = result.acao.toLowerCase();
        const originLower = test.origin.toLowerCase();

        // Check if our malicious origin is reflected/accepted
        if (acaoLower === originLower || acaoLower === "*") {
          testResult.vulnerable = true;
          results.vulnerable = true;

          // Extra severity if credentials are allowed
          const withCreds = result.acac === "true";
          const effectiveSeverity = withCreds ? "critical" : test.severity;

          results.findings.push({
            severity: effectiveSeverity,
            category: "CORS Misconfiguration",
            title: `${test.name}${withCreds ? " (with credentials)" : ""}`,
            description: `${test.description}${withCreds ? ". Credentials are included, allowing full account takeover from the trusted origin." : ""}`,
            url,
            evidence: `Test: ${test.name}\nOrigin sent: ${test.origin}\nACAO: ${result.acao}\nACAC: ${result.acac}\nCredentials exposed: ${withCreds}`,
            module: "cors-deep",
          });
        }
      }

      results.tests.push(testResult);
      await sleep(200);
    }

    // Additional: Check if preflight can be bypassed
    if (!_aborted) {
      const preflightResult = await testPreflightBypass(url);
      if (preflightResult) {
        results.tests.push(preflightResult);
        if (preflightResult.vulnerable) {
          results.vulnerable = true;
          results.findings.push({
            severity: "medium",
            category: "CORS Misconfiguration",
            title: "Preflight bypass possible",
            description: "The server accepts non-standard headers or methods without proper preflight validation.",
            url,
            evidence: preflightResult.evidence,
            module: "cors-deep",
          });
        }
      }
    }

    _running = false;
    return results;
  }

  /**
   * Send a request with a specific Origin header and check CORS response.
   */
  async function sendCORSRequest(url, origin) {
    try {
      const resp = await fetch(url, {
        method: "GET",
        headers: { "Origin": origin },
        credentials: "include",
        signal: AbortSignal.timeout(8000),
      });

      return {
        acao: resp.headers.get("access-control-allow-origin"),
        acac: resp.headers.get("access-control-allow-credentials"),
        acam: resp.headers.get("access-control-allow-methods"),
        acah: resp.headers.get("access-control-allow-headers"),
        statusCode: resp.status,
      };
    } catch (e) {
      return { acao: null, acac: null, error: e.message };
    }
  }

  /**
   * Test if preflight can be bypassed.
   */
  async function testPreflightBypass(url) {
    try {
      // Try with custom header that should trigger preflight
      const resp = await fetch(url, {
        method: "GET",
        headers: {
          "Origin": "https://evil.example.com",
          "X-Custom-Header": "test",
        },
        signal: AbortSignal.timeout(8000),
      });

      const acao = resp.headers.get("access-control-allow-origin");
      const acah = resp.headers.get("access-control-allow-headers");

      if (acao && acah && acah.includes("X-Custom-Header")) {
        return {
          name: "Preflight Bypass",
          vulnerable: true,
          evidence: `Custom header accepted without proper preflight\nACAO: ${acao}\nACAH: ${acah}`,
        };
      }

      return { name: "Preflight Bypass", vulnerable: false };
    } catch (e) {
      return null;
    }
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { testEndpoint, sendCORSRequest, isRunning, abort };
})();
