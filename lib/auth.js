/**
 * Reticle - Authentication Testing Module
 * Detects login forms, tests default/common credentials, and identifies auth weaknesses.
 * Respects rate limiting and provides operator control over credential lists.
 */

const AuthTester = (() => {
  let _running = false;
  let _aborted = false;
  let _results = [];

  const DEFAULT_CREDENTIALS = [
    { username: "admin", password: "admin" },
    { username: "admin", password: "password" },
    { username: "admin", password: "admin123" },
    { username: "admin", password: "123456" },
    { username: "admin", password: "P@ssw0rd" },
    { username: "administrator", password: "administrator" },
    { username: "administrator", password: "password" },
    { username: "root", password: "root" },
    { username: "root", password: "toor" },
    { username: "root", password: "password" },
    { username: "test", password: "test" },
    { username: "user", password: "user" },
    { username: "user", password: "password" },
    { username: "guest", password: "guest" },
    { username: "demo", password: "demo" },
    { username: "operator", password: "operator" },
    { username: "admin", password: "" },
    { username: "admin", password: "1234" },
    { username: "admin", password: "admin1" },
    { username: "sa", password: "sa" },
  ];

  const LOGIN_FORM_INDICATORS = {
    usernameFields: ["username", "user", "login", "email", "user_name", "user_login", "uname", "userid"],
    passwordFields: ["password", "pass", "passwd", "pwd", "user_pass", "user_password"],
    submitIndicators: ["login", "log in", "sign in", "signin", "authenticate", "submit"],
    formActions: ["login", "auth", "authenticate", "session", "signin", "logon"],
  };

  /**
   * Detect login forms on a page.
   * Returns form details suitable for credential testing.
   */
  function detectLoginForms(pageData) {
    const loginForms = [];

    if (!pageData.forms) return loginForms;

    pageData.forms.forEach((form) => {
      const fields = form.fields || [];
      const fieldNames = fields.map((f) => (f.name || "").toLowerCase());
      const fieldTypes = fields.map((f) => (f.type || "").toLowerCase());

      // Must have a password field
      const hasPassword = fieldTypes.includes("password") ||
        fieldNames.some((n) => LOGIN_FORM_INDICATORS.passwordFields.some((p) => n.includes(p)));

      if (!hasPassword) return;

      // Find username field
      const usernameField = fields.find((f) => {
        const name = (f.name || "").toLowerCase();
        const type = (f.type || "").toLowerCase();
        return (
          type === "text" || type === "email" ||
          LOGIN_FORM_INDICATORS.usernameFields.some((u) => name.includes(u))
        );
      });

      // Find password field
      const passwordField = fields.find((f) => {
        const type = (f.type || "").toLowerCase();
        const name = (f.name || "").toLowerCase();
        return type === "password" ||
          LOGIN_FORM_INDICATORS.passwordFields.some((p) => name.includes(p));
      });

      if (usernameField && passwordField) {
        loginForms.push({
          action: form.action || pageData.url,
          method: (form.method || "POST").toUpperCase(),
          usernameField: usernameField.name,
          passwordField: passwordField.name,
          additionalFields: fields.filter(
            (f) => f.name !== usernameField.name &&
                   f.name !== passwordField.name &&
                   f.type === "hidden"
          ),
          formId: form.id || null,
        });
      }
    });

    return loginForms;
  }

  /**
   * Test a login form with a set of credentials.
   * @param {object} formConfig - Output from detectLoginForms
   * @param {array} credentials - [{username, password}] or null for defaults
   * @param {object} options - { delayMs, maxAttempts, detectLockout }
   */
  async function testCredentials(formConfig, credentials = null, options = {}) {
    _running = true;
    _aborted = false;
    _results = [];

    const creds = credentials || DEFAULT_CREDENTIALS;
    const delayMs = options.delayMs || 1000; // Default 1s to avoid lockout
    const maxAttempts = options.maxAttempts || creds.length;
    const detectLockout = options.detectLockout !== false;

    // Get baseline - what does a failed login look like?
    const baseline = await attemptLogin(formConfig, {
      username: "rctl_baseline_" + Date.now(),
      password: "rctl_baseline_" + Math.random(),
    });

    if (!baseline.response) {
      _running = false;
      return { error: "Could not establish baseline response", results: [] };
    }

    const baselineSize = baseline.response.size;
    const baselineStatus = baseline.response.statusCode;
    let consecutiveFailures = 0;
    let lockoutDetected = false;

    for (let i = 0; i < Math.min(creds.length, maxAttempts); i++) {
      if (_aborted) break;
      if (lockoutDetected) break;

      const cred = creds[i];
      const result = await attemptLogin(formConfig, cred);

      const analysis = analyzeLoginResponse(result, baseline);
      const entry = {
        index: i,
        username: cred.username,
        password: cred.password,
        statusCode: result.response ? result.response.statusCode : 0,
        responseSize: result.response ? result.response.size : 0,
        duration: result.duration,
        success: analysis.likelySuccess,
        indicators: analysis.indicators,
        error: result.error,
      };

      _results.push(entry);

      // Lockout detection
      if (detectLockout && result.response) {
        if (result.response.statusCode === 429 || result.response.statusCode === 403) {
          consecutiveFailures++;
          if (consecutiveFailures >= 3) {
            lockoutDetected = true;
            entry.indicators.push("Account lockout or rate limiting detected");
          }
        } else {
          consecutiveFailures = 0;
        }
      }

      // If we found valid credentials, highlight it
      if (analysis.likelySuccess) {
        entry.indicators.push("POSSIBLE VALID CREDENTIALS");
      }

      if (delayMs > 0 && i < creds.length - 1) {
        await sleep(delayMs);
      }
    }

    _running = false;
    return {
      target: formConfig.action,
      results: _results,
      lockoutDetected,
      validCredentials: _results.filter((r) => r.success),
      baseline: {
        statusCode: baselineStatus,
        responseSize: baselineSize,
      },
    };
  }

  /**
   * Attempt a single login.
   */
  async function attemptLogin(formConfig, cred) {
    const body = new URLSearchParams();
    body.set(formConfig.usernameField, cred.username);
    body.set(formConfig.passwordField, cred.password);

    // Include hidden fields (CSRF tokens, etc.)
    if (formConfig.additionalFields) {
      formConfig.additionalFields.forEach((f) => {
        if (f.name && f.value) {
          body.set(f.name, f.value);
        }
      });
    }

    const fetchOptions = {
      method: formConfig.method || "POST",
      credentials: "include",
      redirect: "manual", // Don't follow redirects - we want to see them
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: body.toString(),
    };

    const start = performance.now();
    try {
      const response = await fetch(formConfig.action, fetchOptions);
      const end = performance.now();
      const responseBody = await response.text();
      const responseHeaders = [];
      response.headers.forEach((value, name) => responseHeaders.push({ name, value }));

      return {
        response: {
          statusCode: response.status,
          headers: responseHeaders,
          body: responseBody,
          size: responseBody.length,
        },
        duration: Math.round(end - start),
        error: null,
      };
    } catch (err) {
      return {
        response: null,
        duration: Math.round(performance.now() - start),
        error: err.message,
      };
    }
  }

  /**
   * Analyze a login response vs baseline to determine if login succeeded.
   */
  function analyzeLoginResponse(result, baseline) {
    const indicators = [];
    let likelySuccess = false;

    if (!result.response) return { likelySuccess: false, indicators: ["Request failed"] };

    const resp = result.response;
    const baseResp = baseline.response;

    // Redirect to different page (common on successful login)
    if (resp.statusCode >= 300 && resp.statusCode < 400) {
      const location = resp.headers.find((h) => h.name.toLowerCase() === "location");
      if (location) {
        const locLower = location.value.toLowerCase();
        if (!locLower.includes("login") && !locLower.includes("error") && !locLower.includes("fail")) {
          indicators.push(`Redirect to: ${location.value}`);
          likelySuccess = true;
        }
      }
    }

    // Significant size difference from baseline (different page rendered)
    if (baseResp) {
      const sizeDiff = Math.abs(resp.size - baseResp.size);
      if (sizeDiff > 200) {
        indicators.push(`Response size differs from baseline by ${sizeDiff} bytes`);
        // If response is larger and doesn't contain error keywords, might be success
        if (resp.size > baseResp.size && !containsFailureIndicators(resp.body)) {
          likelySuccess = true;
        }
      }
    }

    // Status code difference from baseline
    if (baseResp && resp.statusCode !== baseResp.statusCode) {
      indicators.push(`Status code differs: ${resp.statusCode} vs baseline ${baseResp.statusCode}`);
      if (resp.statusCode === 200 && baseResp.statusCode === 401) {
        likelySuccess = true;
      }
    }

    // Set-Cookie with session token (new session = likely success)
    const setCookies = resp.headers.filter((h) => h.name.toLowerCase() === "set-cookie");
    if (setCookies.length > 0) {
      indicators.push("New cookies set in response");
      const sessionCookie = setCookies.some((c) =>
        /session|token|auth|sid/i.test(c.value)
      );
      if (sessionCookie) {
        indicators.push("Session cookie set");
        likelySuccess = true;
      }
    }

    // Body analysis
    if (resp.body) {
      if (containsSuccessIndicators(resp.body)) {
        indicators.push("Response contains success indicators");
        likelySuccess = true;
      }
      if (containsFailureIndicators(resp.body)) {
        indicators.push("Response contains failure indicators");
        likelySuccess = false;
      }
    }

    return { likelySuccess, indicators };
  }

  function containsSuccessIndicators(body) {
    const patterns = [
      /welcome/i, /dashboard/i, /logged.?in/i, /my.?account/i,
      /sign.?out/i, /logout/i, /profile/i,
    ];
    return patterns.some((p) => p.test(body));
  }

  function containsFailureIndicators(body) {
    const patterns = [
      /invalid/i, /incorrect/i, /failed/i, /error/i, /wrong/i,
      /denied/i, /unauthorized/i, /bad.?credentials/i,
      /try.?again/i, /not.?found/i,
    ];
    return patterns.some((p) => p.test(body));
  }

  /**
   * Check for authentication weaknesses in the form/response.
   */
  function analyzeAuthMechanisms(formConfig, pageData) {
    const weaknesses = [];

    // Check if login is over HTTP
    if (formConfig.action && formConfig.action.startsWith("http:")) {
      weaknesses.push({
        severity: "critical",
        title: "Login form submits over HTTP",
        description: "Credentials are transmitted in cleartext",
      });
    }

    // Check for missing CSRF token
    const hasCSRF = formConfig.additionalFields &&
      formConfig.additionalFields.some((f) =>
        /csrf|token|nonce/i.test(f.name || "")
      );
    if (!hasCSRF) {
      weaknesses.push({
        severity: "medium",
        title: "No CSRF protection on login form",
        description: "Login form lacks anti-CSRF token",
      });
    }

    // Check for autocomplete on password field
    // (Would need actual DOM inspection from content script)

    // Check if there's account lockout info visible
    if (pageData && pageData.url && pageData.url.startsWith("http:")) {
      weaknesses.push({
        severity: "high",
        title: "Login page served over HTTP",
        description: "The login page itself is loaded without encryption",
      });
    }

    return weaknesses;
  }

  function isRunning() {
    return _running;
  }

  function abort() {
    _aborted = true;
  }

  function getResults() {
    return [..._results];
  }

  function clearResults() {
    _results = [];
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  return {
    detectLoginForms,
    testCredentials,
    analyzeAuthMechanisms,
    isRunning,
    abort,
    getResults,
    clearResults,
    DEFAULT_CREDENTIALS,
    LOGIN_FORM_INDICATORS,
  };
})();
