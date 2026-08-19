/**
 * Reticle - OAuth/OIDC Flaw Detection
 * Tests for missing state parameter, redirect_uri manipulation,
 * token leakage via referrer, and scope escalation.
 *
 * Severity alignment:
 * - Missing state: High (CWE-352, CVSS ~8.1) - CSRF on OAuth flow
 * - Open redirect_uri: High (CWE-601, CVSS ~7.4) - token theft
 * - Token in URL: Medium (CWE-598, CVSS ~5.3) - token exposure
 */

const OAuthFlaws = (() => {
  let _running = false;
  let _aborted = false;

  // Common OAuth endpoint paths
  const OAUTH_PATHS = [
    "/oauth/authorize", "/oauth2/authorize", "/authorize",
    "/oauth/token", "/oauth2/token", "/token",
    "/auth/login", "/login/oauth", "/connect/authorize",
    "/.well-known/openid-configuration",
  ];

  // redirect_uri manipulation payloads
  const REDIRECT_PAYLOADS = [
    { name: "External domain", transform: (uri) => "https://evil.rctl-test.example/callback" },
    { name: "Subdomain", transform: (uri) => { try { const u = new URL(uri); return `https://evil.${u.hostname}/callback`; } catch(e) { return null; } }},
    { name: "Path traversal", transform: (uri) => { try { const u = new URL(uri); return `${u.origin}/../evil`; } catch(e) { return null; } }},
    { name: "Append to path", transform: (uri) => uri + "/../../../evil.rctl-test.example" },
    { name: "At-sign bypass", transform: (uri) => { try { const u = new URL(uri); return `${u.origin}@evil.rctl-test.example/`; } catch(e) { return null; } }},
    { name: "Fragment", transform: (uri) => uri + "#@evil.rctl-test.example" },
    { name: "Parameter pollution", transform: (uri) => uri + "&redirect_uri=https://evil.rctl-test.example/" },
    { name: "URL encoding", transform: (uri) => "https%3A%2F%2Fevil.rctl-test.example%2F" },
    { name: "Backslash", transform: (uri) => uri.replace("//", "//evil.rctl-test.example\\@") },
    { name: "Null byte", transform: (uri) => uri + "%00https://evil.rctl-test.example/" },
  ];

  /**
   * Detect OAuth endpoints on a target.
   */
  async function detectEndpoints(origin) {
    const endpoints = [];

    for (const path of OAUTH_PATHS) {
      try {
        const resp = await fetch(origin + path, {
          method: "GET",
          redirect: "manual",
          signal: AbortSignal.timeout(5000),
        });

        if (resp.status !== 404 && resp.status !== 0) {
          endpoints.push({
            url: origin + path,
            status: resp.status,
            isRedirect: resp.status >= 300 && resp.status < 400,
          });
        }
      } catch (e) {}
    }

    return endpoints;
  }

  /**
   * Test an OAuth authorization URL for common flaws.
   * @param {string} authUrl - Full authorization URL with parameters
   */
  async function testAuthorizationFlow(authUrl, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      url: authUrl,
      findings: [],
      tests: [],
    };

    const urlObj = new URL(authUrl);
    const params = Object.fromEntries(urlObj.searchParams.entries());

    // ── Test 1: Missing state parameter (CSRF) ──
    if (!params.state) {
      results.findings.push({
        severity: "high", // CWE-352
        category: "OAuth CSRF (Missing State)",
        title: "OAuth authorization request missing state parameter",
        description: "The OAuth authorization request does not include a 'state' parameter. This makes the flow vulnerable to CSRF attacks where an attacker can force a victim to authorize the attacker's account.",
        url: authUrl,
        evidence: `Authorization URL parameters: ${urlObj.search}\nMissing: state parameter`,
        module: "oauth-flaws",
      });
    }
    results.tests.push({ name: "State parameter check", hasState: !!params.state });

    // ── Test 2: redirect_uri manipulation ──
    if (params.redirect_uri) {
      const originalRedirect = params.redirect_uri;

      for (const payload of REDIRECT_PAYLOADS) {
        if (_aborted) break;

        const manipulated = payload.transform(originalRedirect);
        if (!manipulated) continue;

        const testUrl = new URL(authUrl);
        testUrl.searchParams.set("redirect_uri", manipulated);

        try {
          const resp = await fetch(testUrl.toString(), {
            redirect: "manual",
            signal: AbortSignal.timeout(8000),
          });

          const test = {
            name: payload.name,
            redirectUri: manipulated,
            status: resp.status,
            accepted: false,
          };

          // If not rejected (200 or 302 without error) = accepted
          if (resp.status >= 200 && resp.status < 400) {
            const location = resp.headers.get("location") || "";
            const body = resp.status === 200 ? await resp.text() : "";

            // Check it wasn't rejected with an error
            if (!location.includes("error=") && !/invalid.*redirect|unauthorized.*redirect/i.test(body)) {
              test.accepted = true;
              results.findings.push({
                severity: "high", // CWE-601
                category: "OAuth Redirect URI Manipulation",
                title: `OAuth redirect_uri accepts external domain (${payload.name})`,
                description: `The authorization server accepted a manipulated redirect_uri pointing to an external domain. An attacker can steal authorization codes or tokens by redirecting the OAuth callback to their server.`,
                url: authUrl,
                evidence: `Original redirect_uri: ${originalRedirect}\nManipulated: ${manipulated}\nTechnique: ${payload.name}\nServer response: HTTP ${resp.status}`,
                module: "oauth-flaws",
              });
              results.tests.push(test);
              break; // One confirmed is enough
            }
          }

          results.tests.push(test);
        } catch (e) {}

        await sleep(300);
      }
    }

    // ── Test 3: Token in URL (implicit flow) ──
    if (params.response_type && params.response_type.includes("token")) {
      results.findings.push({
        severity: "medium", // CWE-598
        category: "OAuth Token Exposure",
        title: "OAuth implicit flow (token in URL fragment)",
        description: "The authorization request uses response_type=token (implicit flow). Access tokens will be returned in the URL fragment, exposing them in browser history and potentially via referrer headers. The implicit flow is deprecated by OAuth 2.1.",
        url: authUrl,
        evidence: `response_type: ${params.response_type}\nTokens returned in URL fragment (browser history, referrer leakage)`,
        module: "oauth-flaws",
      });
    }
    results.tests.push({ name: "Response type check", type: params.response_type || "none" });

    // ── Test 4: Scope escalation ──
    if (params.scope && !_aborted) {
      const escalatedScopes = ["admin", "openid profile email", "read write delete", "*", "all"];
      for (const scope of escalatedScopes) {
        if (_aborted) break;

        const testUrl = new URL(authUrl);
        testUrl.searchParams.set("scope", scope);

        try {
          const resp = await fetch(testUrl.toString(), {
            redirect: "manual",
            signal: AbortSignal.timeout(5000),
          });

          if (resp.status >= 200 && resp.status < 400) {
            const location = resp.headers.get("location") || "";
            if (!location.includes("error=invalid_scope")) {
              results.tests.push({ name: "Scope escalation", scope, accepted: true });
              results.findings.push({
                severity: "medium",
                category: "OAuth Scope Escalation",
                title: `OAuth server accepts escalated scope: "${scope}"`,
                description: "The authorization server accepted a broader scope than originally intended, potentially granting excess permissions.",
                url: authUrl,
                evidence: `Original scope: ${params.scope}\nEscalated scope: ${scope}\nAccepted without error`,
                module: "oauth-flaws",
              });
              break;
            }
          }
        } catch (e) {}

        await sleep(200);
      }
    }

    _running = false;
    return results;
  }

  /**
   * Check OpenID Connect discovery for misconfigurations.
   */
  async function checkOIDCConfig(origin) {
    const results = { findings: [] };

    try {
      const resp = await fetch(`${origin}/.well-known/openid-configuration`, {
        signal: AbortSignal.timeout(5000),
      });

      if (resp.ok) {
        const config = await resp.json();

        // Check for insecure response types
        if (config.response_types_supported && config.response_types_supported.includes("token")) {
          results.findings.push({
            severity: "medium",
            category: "OAuth Configuration",
            title: "OIDC supports implicit flow (token response type)",
            description: "The OpenID Connect configuration advertises support for the implicit flow (response_type=token), which is deprecated due to token exposure risks.",
            url: `${origin}/.well-known/openid-configuration`,
            evidence: `Supported response types: ${config.response_types_supported.join(", ")}`,
            module: "oauth-flaws",
          });
        }

        // Check token endpoint auth methods
        if (config.token_endpoint_auth_methods_supported &&
            config.token_endpoint_auth_methods_supported.includes("none")) {
          results.findings.push({
            severity: "high",
            category: "OAuth Configuration",
            title: "OIDC token endpoint allows no authentication",
            description: "The token endpoint accepts requests without client authentication (method: none). Public clients may be able to exchange codes without proving their identity.",
            url: config.token_endpoint,
            evidence: `Auth methods: ${config.token_endpoint_auth_methods_supported.join(", ")}`,
            module: "oauth-flaws",
          });
        }
      }
    } catch (e) {}

    return results;
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { detectEndpoints, testAuthorizationFlow, checkOIDCConfig, isRunning, abort };
})();
