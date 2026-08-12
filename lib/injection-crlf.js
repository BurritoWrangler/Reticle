/**
 * Reticle - CRLF / HTTP Header Injection Detection
 * Tests parameters for carriage return/line feed injection that allows
 * adding arbitrary HTTP headers or splitting the response.
 */

const CRLFInjection = (() => {
  let _running = false;
  let _aborted = false;

  // Unique marker to detect in injected headers
  const MARKER = "X-CRLF-Test";
  const MARKER_VALUE = "injected-" + Date.now().toString(36);

  // CRLF payloads with various encodings
  const PAYLOADS = [
    // Standard CRLF
    { payload: `%0d%0a${MARKER}: ${MARKER_VALUE}`, encoding: "url-encoded", description: "Standard %0d%0a" },
    { payload: `%0a${MARKER}: ${MARKER_VALUE}`, encoding: "url-encoded-lf", description: "LF only %0a" },
    { payload: `%0d${MARKER}: ${MARKER_VALUE}`, encoding: "url-encoded-cr", description: "CR only %0d" },
    { payload: `\r\n${MARKER}: ${MARKER_VALUE}`, encoding: "raw", description: "Raw CRLF" },

    // Double encoding
    { payload: `%250d%250a${MARKER}: ${MARKER_VALUE}`, encoding: "double-encoded", description: "Double encoded %250d%250a" },

    // Unicode variants
    { payload: `%E5%98%8A%E5%98%8D${MARKER}: ${MARKER_VALUE}`, encoding: "unicode", description: "Unicode CRLF (U+560A U+560D)" },

    // Null byte + CRLF
    { payload: `%00%0d%0a${MARKER}: ${MARKER_VALUE}`, encoding: "null-byte", description: "Null + CRLF" },

    // Response splitting (inject full response)
    { payload: `%0d%0a%0d%0a<html><body>rctl_split_test</body></html>`, encoding: "response-split", description: "HTTP response splitting" },

    // Header injection targeting Set-Cookie
    { payload: `%0d%0aSet-Cookie: rctl_crlf=true`, encoding: "cookie-inject", description: "Cookie injection via CRLF" },

    // XSS via header injection
    { payload: `%0d%0aContent-Type: text/html%0d%0a%0d%0a<script>alert(1)</script>`, encoding: "xss-split", description: "XSS via response splitting" },
  ];

  /**
   * Test a parameter for CRLF injection.
   * Works by injecting CRLF sequences and checking if custom headers appear in response.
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

    // Get baseline response
    const baseResp = await fetchFull(baseUrl);
    if (!baseResp || _aborted) { _running = false; return results; }

    for (const entry of PAYLOADS) {
      if (_aborted) break;

      const url = new URL(baseUrl);

      // For URL-encoded payloads, we need to set the raw query string
      // to avoid double-encoding
      if (entry.encoding === "raw") {
        url.searchParams.set(paramName, entry.payload);
      } else {
        // Build the URL manually to preserve the encoding
        const currentParams = url.searchParams.toString();
        const separator = currentParams ? "&" : "";
        const rawUrl = url.origin + url.pathname + "?" +
          (currentParams ? currentParams + "&" : "") +
          encodeURIComponent(paramName) + "=" + entry.payload;

        const resp = await fetchFull(rawUrl);
        if (!resp) {
          results.tests.push({ payload: entry.payload, description: entry.description, error: true });
          continue;
        }

        const test = {
          payload: entry.payload,
          description: entry.description,
          encoding: entry.encoding,
          headerInjected: false,
          responseSplit: false,
        };

        // Check if our marker appears in response headers
        const hasInjectedHeader = resp.headers.some(
          (h) => h.name.toLowerCase() === MARKER.toLowerCase() ||
                 h.value.includes(MARKER_VALUE)
        );

        if (hasInjectedHeader) {
          test.headerInjected = true;
          results.vulnerable = true;
          results.findings.push({
            severity: "high",
            category: "CRLF / Header Injection",
            title: `Header injection via CRLF in parameter: ${paramName}`,
            description: `Injected CRLF characters caused a custom header to appear in the HTTP response.`,
            url: baseUrl,
            evidence: `Payload: ${entry.payload}\nEncoding: ${entry.description}\nInjected header detected in response`,
            module: "injection-crlf",
          });
        }

        // Check for Set-Cookie injection
        if (entry.encoding === "cookie-inject") {
          const hasCookieHeader = resp.headers.some(
            (h) => h.name.toLowerCase() === "set-cookie" && h.value.includes("rctl_crlf")
          );
          if (hasCookieHeader) {
            test.headerInjected = true;
            results.vulnerable = true;
            results.findings.push({
              severity: "high",
              category: "CRLF / Header Injection",
              title: `Cookie injection via CRLF in parameter: ${paramName}`,
              description: `Injected CRLF characters allowed setting arbitrary cookies.`,
              url: baseUrl,
              evidence: `Payload: ${entry.payload}\nSet-Cookie header injected`,
              module: "injection-crlf",
            });
          }
        }

        // Check for response splitting (body injection)
        if (entry.encoding === "response-split" || entry.encoding === "xss-split") {
          if (resp.body.includes("rctl_split_test") || resp.body.includes("<script>alert(1)</script>")) {
            test.responseSplit = true;
            results.vulnerable = true;
            results.findings.push({
              severity: "critical",
              category: "HTTP Response Splitting",
              title: `Response splitting via CRLF in parameter: ${paramName}`,
              description: `Injected content appeared as part of the HTTP response body, indicating full response splitting.`,
              url: baseUrl,
              evidence: `Payload: ${entry.payload}\nInjected content found in response body`,
              module: "injection-crlf",
            });
          }
        }

        // Check for reflected CRLF indicators in body (some apps echo the value)
        if (!test.headerInjected && !test.responseSplit) {
          if (resp.body.includes(MARKER + ":") || resp.body.includes(MARKER_VALUE)) {
            test.reflectedInBody = true;
            results.findings.push({
              severity: "medium",
              category: "CRLF / Header Injection",
              title: `CRLF payload reflected in body for parameter: ${paramName}`,
              description: `The CRLF payload content was reflected in the response body, which may indicate partial processing.`,
              url: baseUrl,
              evidence: `Payload: ${entry.payload}\nMarker found in response body`,
              module: "injection-crlf",
            });
          }
        }

        results.tests.push(test);
        if (results.vulnerable) break;
        await sleep(200);
        continue;
      }

      // Handle raw CRLF payload via standard fetch
      url.searchParams.set(paramName, entry.payload);
      const resp = await fetchFull(url.toString());
      if (!resp) continue;

      results.tests.push({ payload: entry.payload, description: entry.description, statusCode: resp.status });
      await sleep(200);
    }

    _running = false;
    return results;
  }

  async function fetchFull(url) {
    try {
      const resp = await fetch(url, {
        credentials: "include",
        redirect: "manual",
        signal: AbortSignal.timeout(10000),
      });
      const body = await resp.text();
      const headers = [];
      resp.headers.forEach((value, name) => headers.push({ name, value }));
      return { status: resp.status, headers, body };
    } catch (e) {
      return null;
    }
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { testParameter, isRunning, abort };
})();
