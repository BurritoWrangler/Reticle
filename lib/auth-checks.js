/**
 * Reticle - Authentication & Session Security Checks
 * Tests password policy, account enumeration, session fixation, and logout verification.
 *
 * NIST/CWE severity alignment:
 * - Account enumeration: Medium (CWE-204, CVSS ~5.3) - information exposure
 * - Session fixation: High (CWE-384, CVSS ~8.1) - session hijacking
 * - Logout not invalidating: Medium (CWE-613, CVSS ~6.5) - insufficient session expiration
 * - Weak password policy: Medium (CWE-521, CVSS ~5.0) - weak credential requirements
 */

const AuthChecks = (() => {
  let _running = false;
  let _aborted = false;

  const WEAK_PASSWORDS = ["password", "123456", "a", "ab", "abc", "1234", "pass", "test"];

  /**
   * Test password policy on a registration/change-password form.
   */
  async function testPasswordPolicy(url, config) {
    _running = true;
    _aborted = false;

    const { usernameField, passwordField, confirmField, method, additionalFields } = config;
    const results = { url, weaknesses: [], findings: [] };

    const testCases = [
      { password: "a", description: "1-character password", weakness: "Minimum length not enforced" },
      { password: "abcd", description: "4-character password", weakness: "Allows very short passwords (<8 chars)" },
      { password: "password", description: "Common password", weakness: "Common passwords not blocked" },
      { password: "12345678", description: "All numeric", weakness: "No complexity requirement (accepts all-numeric)" },
      { password: "aaaaaaaa", description: "Repeated character", weakness: "No character diversity requirement" },
      { password: "password1", description: "Simple pattern", weakness: "Trivial patterns accepted" },
    ];

    for (const test of testCases) {
      if (_aborted) break;

      const body = new URLSearchParams();
      body.set(usernameField || "username", "reticle_policy_test_" + Date.now());
      body.set(passwordField || "password", test.password);
      if (confirmField) body.set(confirmField, test.password);
      if (additionalFields) {
        additionalFields.forEach((f) => body.set(f.name, f.value));
      }

      try {
        const resp = await fetch(url, {
          method: method || "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: body.toString(),
          credentials: "include",
          redirect: "manual",
          signal: AbortSignal.timeout(10000),
        });
        const respBody = await resp.text();

        // Check if the password was accepted (no error about strength)
        const rejected = /too short|too weak|complexity|strength|must contain|minimum.*\d|at least/i.test(respBody);
        if (!rejected && resp.status < 400) {
          results.weaknesses.push({ test: test.description, weakness: test.weakness });
        }
      } catch (e) {}

      await sleep(500);
    }

    if (results.weaknesses.length > 0) {
      results.findings.push({
        severity: "medium", // CWE-521, CVSS ~5.0
        category: "Weak Password Policy",
        title: "Insufficient password strength requirements",
        description: `The application accepted ${results.weaknesses.length} weak password(s). ${results.weaknesses.map((w) => w.weakness).join("; ")}.`,
        url,
        evidence: `Accepted passwords:\n${results.weaknesses.map((w) => `  "${w.test}": ${w.weakness}`).join("\n")}`,
        module: "auth-checks",
      });
    }

    _running = false;
    return results;
  }

  /**
   * Test for account enumeration via login/forgot-password responses.
   */
  async function testAccountEnumeration(url, config) {
    _running = true;
    _aborted = false;

    const { usernameField, passwordField, method } = config;
    const results = { url, enumerable: false, findings: [], tests: [] };

    // Test with a username that definitely doesn't exist
    const fakeUser = "reticle_nonexistent_" + Date.now().toString(36);
    const realUsers = config.knownUsers || ["admin", "test", "user"];

    const fakeResp = await attemptLogin(url, usernameField, passwordField, fakeUser, "wrongpass123!", method);
    if (!fakeResp || _aborted) { _running = false; return results; }

    await sleep(500);

    for (const realUser of realUsers) {
      if (_aborted) break;

      const realResp = await attemptLogin(url, usernameField, passwordField, realUser, "wrongpass123!", method);
      if (!realResp) continue;

      const diff = {
        user: realUser,
        statusDiff: fakeResp.status !== realResp.status,
        sizeDiff: Math.abs(fakeResp.body.length - realResp.body.length),
        timingDiff: Math.abs(fakeResp.duration - realResp.duration),
        bodyDiff: fakeResp.body !== realResp.body,
      };

      // Significant differences indicate enumeration
      if (diff.statusDiff || diff.sizeDiff > 50 || diff.timingDiff > 1000) {
        results.enumerable = true;
        results.tests.push(diff);
      }

      await sleep(500);
    }

    if (results.enumerable) {
      results.findings.push({
        severity: "medium", // CWE-204, CVSS ~5.3
        category: "Account Enumeration",
        title: "User account enumeration possible via login response",
        description: "The application returns different responses for valid vs invalid usernames, allowing an attacker to determine which accounts exist.",
        url,
        evidence: `Tested usernames: ${realUsers.join(", ")}\nDifferences detected in: ${results.tests.map((t) => `${t.user} (status:${t.statusDiff}, size:${t.sizeDiff}B, timing:${t.timingDiff}ms)`).join("; ")}`,
        module: "auth-checks",
      });
    }

    _running = false;
    return results;
  }

  /**
   * Test for session fixation (session ID doesn't change after login).
   */
  async function testSessionFixation(loginUrl, config) {
    _running = true;

    const results = { url: loginUrl, fixable: false, findings: [] };
    const { usernameField, passwordField, username, password } = config;

    try {
      // Get session before login
      const preLogin = await fetch(loginUrl, { credentials: "include", signal: AbortSignal.timeout(10000) });
      const preHeaders = [];
      preLogin.headers.forEach((v, k) => preHeaders.push({ name: k, value: v }));
      const preCookies = preHeaders.filter((h) => h.name === "set-cookie").map((h) => h.value.split(";")[0]);

      // Perform login
      const body = new URLSearchParams();
      body.set(usernameField || "username", username || "admin");
      body.set(passwordField || "password", password || "admin");

      const loginResp = await fetch(loginUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
        credentials: "include",
        redirect: "manual",
        signal: AbortSignal.timeout(10000),
      });

      const postHeaders = [];
      loginResp.headers.forEach((v, k) => postHeaders.push({ name: k, value: v }));
      const postCookies = postHeaders.filter((h) => h.name === "set-cookie").map((h) => h.value.split(";")[0]);

      // Compare session cookies - if no new session cookie was set, fixation is possible
      if (preCookies.length > 0 && postCookies.length === 0) {
        results.fixable = true;
        results.findings.push({
          severity: "high", // CWE-384, CVSS ~8.1
          category: "Session Fixation",
          title: "Session ID not regenerated after authentication",
          description: "The application does not issue a new session identifier after successful login. An attacker who sets a known session ID before authentication can hijack the session afterward.",
          url: loginUrl,
          evidence: `Pre-login cookies: ${preCookies.join("; ")}\nPost-login: No new session cookie issued`,
          module: "auth-checks",
        });
      }
    } catch (e) {}

    _running = false;
    return results;
  }

  /**
   * Test logout by replaying the session after logout.
   */
  async function testLogoutVerification(logoutUrl, protectedUrl, config) {
    _running = true;

    const results = { findings: [] };

    try {
      // Access protected page (should work)
      const before = await fetch(protectedUrl, { credentials: "include", signal: AbortSignal.timeout(10000) });
      const beforeStatus = before.status;

      // Perform logout
      await fetch(logoutUrl, { method: config.method || "POST", credentials: "include", signal: AbortSignal.timeout(10000) });

      await sleep(500);

      // Try accessing protected page again
      const after = await fetch(protectedUrl, { credentials: "include", signal: AbortSignal.timeout(10000) });
      const afterStatus = after.status;
      const afterBody = await after.text();

      // If still accessible, session not invalidated
      if (beforeStatus >= 200 && beforeStatus < 400 && afterStatus >= 200 && afterStatus < 400) {
        if (!/login|sign.?in|unauthorized/i.test(afterBody)) {
          results.findings.push({
            severity: "medium", // CWE-613, CVSS ~6.5
            category: "Insufficient Session Expiration",
            title: "Session not invalidated after logout",
            description: "After logout, the session token remains valid and can access protected resources. An attacker with a stolen session token retains access even after the victim logs out.",
            url: logoutUrl,
            evidence: `Protected URL: ${protectedUrl}\nBefore logout: HTTP ${beforeStatus}\nAfter logout: HTTP ${afterStatus} (still accessible)`,
            module: "auth-checks",
          });
        }
      }
    } catch (e) {}

    _running = false;
    return results;
  }

  async function attemptLogin(url, userField, passField, user, pass, method) {
    const body = new URLSearchParams();
    body.set(userField || "username", user);
    body.set(passField || "password", pass);

    const start = performance.now();
    try {
      const resp = await fetch(url, {
        method: method || "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
        credentials: "include",
        redirect: "manual",
        signal: AbortSignal.timeout(10000),
      });
      const respBody = await resp.text();
      return { status: resp.status, body: respBody, duration: performance.now() - start };
    } catch (e) {
      return null;
    }
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { testPasswordPolicy, testAccountEnumeration, testSessionFixation, testLogoutVerification, isRunning, abort };
})();
