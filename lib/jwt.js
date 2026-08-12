/**
 * Reticle - JWT Analyzer
 * Decodes JWT tokens, tests for 'none' algorithm, weak HMAC keys,
 * expired tokens still accepted, and missing/invalid claims.
 */

const JWTAnalyzer = (() => {
  // Common weak secrets for HMAC brute-force
  const WEAK_SECRETS = [
    "secret", "password", "123456", "key", "jwt_secret", "changeme",
    "test", "admin", "default", "private", "mysecret", "supersecret",
    "jwt", "token", "auth", "secure", "application", "HS256",
    "1234567890", "qwerty", "abc123", "letmein", "welcome",
    "", " ", "null", "undefined", "true", "false",
  ];

  /**
   * Decode a JWT without verification.
   */
  function decode(token) {
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return { error: "Not a valid JWT (expected 3 parts)" };

      const header = JSON.parse(base64UrlDecode(parts[0]));
      const payload = JSON.parse(base64UrlDecode(parts[1]));
      const signature = parts[2];

      return {
        raw: token,
        header,
        payload,
        signature,
        algorithm: header.alg || "none",
        type: header.typ || "JWT",
      };
    } catch (e) {
      return { error: `Decode failed: ${e.message}` };
    }
  }

  /**
   * Full security analysis of a JWT.
   */
  function analyze(token) {
    const decoded = decode(token);
    if (decoded.error) return { ...decoded, findings: [] };

    const findings = [];
    const now = Math.floor(Date.now() / 1000);

    // Check algorithm
    if (decoded.header.alg === "none" || decoded.header.alg === "None" || decoded.header.alg === "NONE") {
      findings.push({
        severity: "critical",
        category: "JWT Security",
        title: "JWT uses 'none' algorithm",
        description: "The token specifies no signature algorithm, meaning it can be forged without a key.",
        evidence: `Algorithm: ${decoded.header.alg}`,
      });
    }

    if (decoded.header.alg === "HS256" && decoded.header.typ === "JWT") {
      findings.push({
        severity: "info",
        category: "JWT Security",
        title: "JWT uses HS256 (symmetric HMAC)",
        description: "HS256 is vulnerable to brute-force if a weak secret is used. Consider RS256 for better security.",
        evidence: `Algorithm: HS256`,
      });
    }

    // Check expiration
    if (decoded.payload.exp) {
      if (decoded.payload.exp < now) {
        findings.push({
          severity: "medium",
          category: "JWT Security",
          title: "JWT token is expired",
          description: `The token expired at ${new Date(decoded.payload.exp * 1000).toISOString()}. If the application still accepts it, that's a vulnerability.`,
          evidence: `exp: ${decoded.payload.exp} (${new Date(decoded.payload.exp * 1000).toISOString()})`,
        });
      }
    } else {
      findings.push({
        severity: "medium",
        category: "JWT Security",
        title: "JWT has no expiration claim",
        description: "The token never expires, meaning a stolen token grants permanent access.",
        evidence: "No 'exp' claim present",
      });
    }

    // Check issued-at
    if (!decoded.payload.iat) {
      findings.push({
        severity: "low",
        category: "JWT Security",
        title: "JWT missing 'iat' (issued at) claim",
        description: "Without iat, it's impossible to determine when the token was created.",
        evidence: "No 'iat' claim",
      });
    }

    // Check not-before
    if (decoded.payload.nbf && decoded.payload.nbf > now) {
      findings.push({
        severity: "info",
        category: "JWT Security",
        title: "JWT is not yet valid (nbf in future)",
        description: `Token becomes valid at ${new Date(decoded.payload.nbf * 1000).toISOString()}.`,
        evidence: `nbf: ${decoded.payload.nbf}`,
      });
    }

    // Check for sensitive data in payload
    const sensitiveKeys = ["password", "secret", "ssn", "credit_card", "cc_number", "api_key"];
    for (const key of Object.keys(decoded.payload)) {
      if (sensitiveKeys.some((s) => key.toLowerCase().includes(s))) {
        findings.push({
          severity: "high",
          category: "JWT Security",
          title: `Sensitive data in JWT payload: ${key}`,
          description: "JWT payloads are base64-encoded (not encrypted). Sensitive data should never be stored in tokens.",
          evidence: `Key: ${key}`,
        });
      }
    }

    // Check for admin/role claims that might be modifiable
    const privilegeClaims = ["admin", "role", "is_admin", "isAdmin", "privilege", "access_level"];
    for (const key of Object.keys(decoded.payload)) {
      if (privilegeClaims.includes(key)) {
        findings.push({
          severity: "info",
          category: "JWT Security",
          title: `Privilege claim in JWT: ${key} = ${decoded.payload[key]}`,
          description: "If the algorithm can be downgraded to 'none' or the key is weak, this claim could be modified for privilege escalation.",
          evidence: `${key}: ${JSON.stringify(decoded.payload[key])}`,
        });
      }
    }

    // Check kid (key ID) for injection
    if (decoded.header.kid) {
      findings.push({
        severity: "info",
        category: "JWT Security",
        title: `JWT has 'kid' header parameter`,
        description: "The 'kid' parameter could be vulnerable to injection (SQL injection, directory traversal) depending on server implementation.",
        evidence: `kid: ${decoded.header.kid}`,
      });
    }

    // Check jku/x5u for SSRF
    if (decoded.header.jku || decoded.header.x5u) {
      const url = decoded.header.jku || decoded.header.x5u;
      findings.push({
        severity: "high",
        category: "JWT Security",
        title: `JWT references external key URL (${decoded.header.jku ? "jku" : "x5u"})`,
        description: "The token specifies an external URL for key retrieval. If the server fetches this URL, it may be vulnerable to SSRF or key substitution.",
        evidence: `URL: ${url}`,
      });
    }

    return { ...decoded, findings, analysis: { claimCount: Object.keys(decoded.payload).length } };
  }

  /**
   * Test if a server accepts a token with 'none' algorithm.
   * @param {string} url - Endpoint that requires the JWT
   * @param {string} token - Original valid JWT
   * @param {string} headerName - Header name (default: Authorization)
   */
  async function testNoneAlgorithm(url, token, headerName = "Authorization") {
    const decoded = decode(token);
    if (decoded.error) return { error: decoded.error };

    // Create a new token with alg: none and no signature
    const newHeader = { ...decoded.header, alg: "none" };
    const forgedToken = base64UrlEncode(JSON.stringify(newHeader)) + "." +
                        base64UrlEncode(JSON.stringify(decoded.payload)) + ".";

    // Send with forged token
    const headerValue = headerName === "Authorization" ? `Bearer ${forgedToken}` : forgedToken;

    try {
      const resp = await fetch(url, {
        headers: { [headerName]: headerValue },
        credentials: "include",
        signal: AbortSignal.timeout(10000),
      });
      const body = await resp.text();

      const accepted = resp.status >= 200 && resp.status < 400 && !/unauthorized|invalid.*token|forbidden/i.test(body);

      return {
        forgedToken,
        statusCode: resp.status,
        accepted,
        finding: accepted ? {
          severity: "critical",
          category: "JWT None Algorithm",
          title: "Server accepts JWT with 'none' algorithm",
          description: "The server accepted a token with algorithm set to 'none' and no signature. Any token can be forged.",
          url,
          evidence: `Forged token accepted with status ${resp.status}`,
          module: "jwt",
        } : null,
      };
    } catch (e) {
      return { error: e.message };
    }
  }

  /**
   * Brute-force HMAC secret.
   * @param {string} token - JWT to crack
   * @param {array} wordlist - Secrets to try (default: built-in weak list)
   */
  async function bruteForceSecret(token, wordlist = null) {
    const secrets = wordlist || WEAK_SECRETS;
    const parts = token.split(".");
    if (parts.length !== 3) return { error: "Invalid token" };

    const signingInput = parts[0] + "." + parts[1];
    const signature = parts[2];

    const results = { tested: 0, found: null, secret: null };

    for (const secret of secrets) {
      results.tested++;

      try {
        // Use SubtleCrypto to compute HMAC-SHA256
        const key = await crypto.subtle.importKey(
          "raw",
          new TextEncoder().encode(secret),
          { name: "HMAC", hash: "SHA-256" },
          false,
          ["sign"]
        );

        const sig = await crypto.subtle.sign(
          "HMAC",
          key,
          new TextEncoder().encode(signingInput)
        );

        const computed = base64UrlEncode(String.fromCharCode(...new Uint8Array(sig)));

        if (computed === signature) {
          results.found = true;
          results.secret = secret;
          break;
        }
      } catch (e) {}
    }

    return results;
  }

  /**
   * Create a modified token (for testing purposes).
   */
  function forge(token, payloadOverrides, secret = null) {
    const decoded = decode(token);
    if (decoded.error) return { error: decoded.error };

    const newPayload = { ...decoded.payload, ...payloadOverrides };
    const headerB64 = base64UrlEncode(JSON.stringify(decoded.header));
    const payloadB64 = base64UrlEncode(JSON.stringify(newPayload));
    const signingInput = headerB64 + "." + payloadB64;

    if (decoded.header.alg === "none" || !secret) {
      return { token: signingInput + "." };
    }

    // Would need HMAC signing with the secret here
    // For now, return unsigned (testing none algorithm acceptance)
    return { token: signingInput + ".", note: "Unsigned - use with none algorithm test" };
  }

  /**
   * Detect JWTs in various locations (cookies, localStorage references, headers).
   */
  function detectTokens(data) {
    const tokens = [];
    const jwtPattern = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g;

    // Check cookies
    if (data.cookies) {
      for (const cookie of data.cookies) {
        const matches = cookie.value.match(jwtPattern);
        if (matches) {
          matches.forEach((t) => tokens.push({ value: t, source: "cookie", name: cookie.name }));
        }
      }
    }

    // Check headers
    if (data.headers) {
      for (const header of data.headers) {
        const matches = header.value.match(jwtPattern);
        if (matches) {
          matches.forEach((t) => tokens.push({ value: t, source: "header", name: header.name }));
        }
      }
    }

    // Check body/response
    if (data.body) {
      const matches = data.body.match(jwtPattern);
      if (matches) {
        matches.forEach((t) => tokens.push({ value: t, source: "body", name: "" }));
      }
    }

    return tokens;
  }

  // ── Utilities ──

  function base64UrlDecode(str) {
    const padded = str + "=".repeat((4 - (str.length % 4)) % 4);
    const base64 = padded.replace(/-/g, "+").replace(/_/g, "/");
    return atob(base64);
  }

  function base64UrlEncode(str) {
    // Handle both string and binary data
    const base64 = btoa(str);
    return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  return {
    decode,
    analyze,
    testNoneAlgorithm,
    bruteForceSecret,
    forge,
    detectTokens,
    WEAK_SECRETS,
  };
})();
