/**
 * Reticle - Input Handling Security Checks
 * Tests file upload restrictions, HTTP method tampering, and parameter pollution.
 *
 * NIST/CWE severity alignment:
 * - Unrestricted file upload: High (CWE-434, CVSS ~7.5-9.8) - can lead to RCE
 * - HTTP method tampering: Medium (CWE-650, CVSS ~5.3-6.5) - access control bypass
 * - Parameter pollution: Medium (CWE-235, CVSS ~5.3) - validation bypass
 */

const InputChecks = (() => {
  let _running = false;
  let _aborted = false;

  // Dangerous file extensions to test upload restrictions
  const DANGEROUS_EXTENSIONS = [
    { ext: ".php", mime: "application/x-php", risk: "PHP code execution" },
    { ext: ".php5", mime: "application/x-php", risk: "PHP5 code execution" },
    { ext: ".phtml", mime: "application/x-php", risk: "PHP code execution" },
    { ext: ".jsp", mime: "application/x-jsp", risk: "JSP code execution" },
    { ext: ".aspx", mime: "application/x-aspx", risk: "ASPX code execution" },
    { ext: ".asp", mime: "application/x-asp", risk: "ASP code execution" },
    { ext: ".py", mime: "text/x-python", risk: "Python code execution" },
    { ext: ".rb", mime: "text/x-ruby", risk: "Ruby code execution" },
    { ext: ".sh", mime: "application/x-sh", risk: "Shell script execution" },
    { ext: ".html", mime: "text/html", risk: "Stored XSS via HTML upload" },
    { ext: ".svg", mime: "image/svg+xml", risk: "XSS via SVG upload" },
    { ext: ".php.jpg", mime: "image/jpeg", risk: "Double extension bypass" },
    { ext: ".jpg.php", mime: "application/x-php", risk: "Extension order bypass" },
    { ext: ".php%00.jpg", mime: "image/jpeg", risk: "Null byte extension bypass" },
  ];

  /**
   * Test file upload restrictions.
   * Attempts to upload files with dangerous extensions.
   */
  async function testFileUpload(url, config = {}) {
    _running = true;
    _aborted = false;

    const results = { url, accepted: [], findings: [] };
    const fieldName = config.fieldName || "file";

    for (const ext of DANGEROUS_EXTENSIONS) {
      if (_aborted) break;

      const filename = `test${ext.ext}`;
      const content = ext.ext.includes("php") ? "<?php echo 'test'; ?>" :
                      ext.ext.includes("html") ? "<script>alert(1)</script>" :
                      "test content";

      const formData = new FormData();
      formData.append(fieldName, new Blob([content], { type: ext.mime }), filename);

      // Add any additional fields
      if (config.additionalFields) {
        config.additionalFields.forEach((f) => formData.append(f.name, f.value));
      }

      try {
        const resp = await fetch(url, {
          method: "POST",
          body: formData,
          credentials: "include",
          signal: AbortSignal.timeout(10000),
        });

        const respBody = await resp.text();
        const accepted = resp.status >= 200 && resp.status < 400 &&
          !/rejected|not allowed|invalid.*type|forbidden.*extension|unsupported/i.test(respBody);

        if (accepted) {
          results.accepted.push({ filename, extension: ext.ext, risk: ext.risk, status: resp.status });
        }
      } catch (e) {}

      await sleep(300);
    }

    if (results.accepted.length > 0) {
      const hasRCE = results.accepted.some((a) => /execution/i.test(a.risk));
      results.findings.push({
        severity: hasRCE ? "high" : "medium", // CWE-434
        category: "Unrestricted File Upload",
        title: `Dangerous file types accepted (${results.accepted.length} types)`,
        description: `The upload endpoint accepts files with dangerous extensions that could lead to ${hasRCE ? "remote code execution" : "stored XSS or content injection"}.`,
        url,
        evidence: `Accepted:\n${results.accepted.map((a) => `  ${a.filename} (${a.risk})`).join("\n")}`,
        module: "input-checks",
      });
    }

    _running = false;
    return results;
  }

  /**
   * Test HTTP method tampering.
   * Checks if changing the HTTP method bypasses access controls.
   */
  async function testMethodTampering(url, options = {}) {
    _running = true;
    _aborted = false;

    const results = { url, findings: [], tests: [] };
    const methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
    const originalMethod = options.originalMethod || "GET";

    // Get baseline with original method
    const baseline = await sendMethod(url, originalMethod);
    if (!baseline || _aborted) { _running = false; return results; }

    for (const method of methods) {
      if (_aborted) break;
      if (method === originalMethod) continue;

      const resp = await sendMethod(url, method);
      if (!resp) continue;

      const test = { method, status: resp.status, size: resp.body.length };

      // If original returns 403/401 but another method returns 200 = bypass
      if (baseline.status >= 400 && resp.status >= 200 && resp.status < 400) {
        test.bypass = true;
        results.findings.push({
          severity: "medium", // CWE-650, CVSS ~6.5
          category: "HTTP Method Tampering",
          title: `Access control bypass via ${method} method`,
          description: `The endpoint returns ${baseline.status} for ${originalMethod} but ${resp.status} for ${method}, indicating the access control is method-dependent and bypassable.`,
          url,
          evidence: `Original: ${originalMethod} → HTTP ${baseline.status}\nBypassed: ${method} → HTTP ${resp.status}`,
          module: "input-checks",
        });
      }

      // Unexpected methods allowed (PUT/DELETE on what should be read-only)
      if (["PUT", "DELETE", "PATCH"].includes(method) && resp.status < 400 && resp.status !== 405) {
        test.unexpected = true;
        results.findings.push({
          severity: "low", // Informational unless confirmed destructive
          category: "HTTP Method Allowed",
          title: `${method} method accepted on ${new URL(url).pathname}`,
          description: `The endpoint accepts ${method} requests (HTTP ${resp.status}). Verify this is intentional and not an unintended write/delete capability.`,
          url,
          evidence: `${method} ${url} → HTTP ${resp.status}`,
          module: "input-checks",
        });
      }

      results.tests.push(test);
      await sleep(200);
    }

    _running = false;
    return results;
  }

  /**
   * Test HTTP parameter pollution.
   * Sends duplicate parameters to detect parsing inconsistencies.
   */
  async function testParameterPollution(baseUrl, paramName, options = {}) {
    _running = true;
    _aborted = false;

    const results = { url: baseUrl, parameter: paramName, findings: [], tests: [] };
    const originalValue = new URL(baseUrl).searchParams.get(paramName) || "1";

    // Get baseline
    const baseResp = await fetchBody(baseUrl);
    if (!baseResp || _aborted) { _running = false; return results; }

    // Test: duplicate parameter with different values
    const pollutedUrl = `${baseUrl}&${encodeURIComponent(paramName)}=injected_hpp`;
    const pollutedResp = await fetchBody(pollutedUrl);

    if (pollutedResp && pollutedResp !== baseResp) {
      const usesSecond = pollutedResp.includes("injected_hpp");
      const test = { type: "duplicate", usesSecond, sizeDiff: Math.abs(pollutedResp.length - baseResp.length) };
      results.tests.push(test);

      if (usesSecond || test.sizeDiff > 100) {
        results.findings.push({
          severity: "medium", // CWE-235, CVSS ~5.3
          category: "HTTP Parameter Pollution",
          title: `Parameter pollution in: ${paramName}`,
          description: `Duplicate parameters cause different behavior. The server uses the ${usesSecond ? "last" : "different"} value, which may allow bypassing input validation performed on the first value.`,
          url: baseUrl,
          evidence: `Parameter: ${paramName}\nOriginal: ${originalValue}\nPolluted URL: ${pollutedUrl}\nResult: ${usesSecond ? "Second value used" : "Behavioral difference detected"}`,
          module: "input-checks",
        });
      }
    }

    // Test: array notation
    const arrayUrl = baseUrl.replace(
      `${encodeURIComponent(paramName)}=${encodeURIComponent(originalValue)}`,
      `${encodeURIComponent(paramName)}[]=${encodeURIComponent(originalValue)}`
    );
    const arrayResp = await fetchBody(arrayUrl);
    if (arrayResp && /error|exception|array|unexpected/i.test(arrayResp) && !/error|exception/i.test(baseResp)) {
      results.findings.push({
        severity: "low",
        category: "HTTP Parameter Pollution",
        title: `Array notation causes error in: ${paramName}`,
        description: "Sending the parameter as an array (param[]) causes an error, revealing backend parsing behavior.",
        url: baseUrl,
        evidence: `Array URL: ${arrayUrl}\nCaused error in response`,
        module: "input-checks",
      });
    }

    _running = false;
    return results;
  }

  async function sendMethod(url, method) {
    try {
      const resp = await fetch(url, {
        method,
        credentials: "include",
        signal: AbortSignal.timeout(8000),
      });
      const body = await resp.text();
      return { status: resp.status, body };
    } catch (e) {
      return null;
    }
  }

  async function fetchBody(url) {
    try {
      const resp = await fetch(url, { credentials: "include", signal: AbortSignal.timeout(8000) });
      return await resp.text();
    } catch (e) {
      return null;
    }
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { testFileUpload, testMethodTampering, testParameterPollution, isRunning, abort };
})();
