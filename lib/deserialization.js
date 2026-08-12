/**
 * Reticle - Insecure Deserialization Detection Module
 * Detects serialized objects in cookies, parameters, and headers.
 * Tests for deserialization errors indicating vulnerable processing.
 */

const DeserializationTester = (() => {
  let _running = false;
  let _aborted = false;

  // Serialization format signatures
  const SERIALIZATION_SIGNATURES = [
    { name: "Java Serialized Object", pattern: /^rO0AB|^aced0005/, encoding: "base64/hex", severity: "high" },
    { name: "PHP Serialized", pattern: /^[OasiCd]:\d+:/, encoding: "raw", severity: "high" },
    { name: ".NET ViewState", pattern: /^\/wEP|^__VIEWSTATE/, encoding: "base64", severity: "medium" },
    { name: "Python Pickle", pattern: /^\x80\x04\x95|^gASV/, encoding: "binary/base64", severity: "high" },
    { name: "Ruby Marshal", pattern: /^\x04\x08/, encoding: "binary", severity: "high" },
    { name: "Node.js Serialize", pattern: /\{"rce":|_$$ND_FUNC\$\$_/, encoding: "json", severity: "critical" },
    { name: "YAML", pattern: /^---\s|!!python|!!ruby/, encoding: "raw", severity: "high" },
  ];

  // Malformed payloads to trigger deserialization errors
  const ERROR_PAYLOADS = {
    java: [
      "rO0ABXNyABFqYXZhLmxhbmcuQm9vbGVhbtWL5JBcljKEAgABWgAFdmFsdWV4cAA=", // Truncated
      "rO0ABXNyAA1JbnZhbGlkQ2xhc3MAAAAAAAAAAAIAC", // Invalid class
      "aced00057372000f6a6176612e6c616e672e426f6f6c65616e", // Hex, truncated
    ],
    php: [
      'O:4:"Test":0:{}', // Simple object
      'a:1:{s:3:"rce";O:4:"Test":0:{}}', // Nested object
      'O:99:"NonExistentClassNameThatShouldTriggerError":0:{}', // Missing class
      'O:4:"Test":1:{s:4:"test";s:' + "9999" + ':"x";}', // Malformed length
    ],
    dotnet: [
      "/wEPDwUKLTEyMzQ1Njc4OQ==", // Minimal ViewState
    ],
    python: [
      "gASVFAAAAAAAAACMCGJ1aWx0aW5zlIwFcHJpbnSUk5Qu", // Benign pickle
    ],
    node: [
      '{"rce":"_$$ND_FUNC$$_function(){return 1}()"}',
      '{"__proto__":{"isAdmin":true}}', // Prototype pollution via JSON
    ],
    yaml: [
      "--- !!python/object:__main__.Test {}",
      "--- !!ruby/object:Gem::Requirement\n  requirements: !ruby/object:Gem::StubSpecification\n    name: test",
    ],
  };

  // Error patterns indicating deserialization processing
  const ERROR_PATTERNS = [
    // Java
    /ClassNotFoundException/i,
    /java\.io\.InvalidClassException/i,
    /java\.io\.StreamCorruptedException/i,
    /ObjectInputStream/i,
    /Serializable/i,
    /deserialization/i,
    /readObject/i,

    // PHP
    /unserialize\(\)/i,
    /allowed_classes/i,
    /incomplete class/i,
    /O:\d+:"[^"]*":\d+:{/,

    // .NET
    /TypeInitializationException/i,
    /ViewState.*invalid/i,
    /deserialize.*failed/i,
    /BinaryFormatter/i,
    /ObjectStateFormatter/i,

    // Python
    /unpickle/i,
    /pickle\.loads/i,
    /UnpicklingError/i,

    // General
    /SerializationException/i,
    /MarshalError/i,
    /unmarshal/i,
  ];

  /**
   * Detect serialized data in cookies, parameters, and headers.
   */
  function detectSerialized(data) {
    const found = [];

    // Check cookies
    if (data.cookies) {
      for (const cookie of data.cookies) {
        const decoded = tryDecode(cookie.value);
        for (const sig of SERIALIZATION_SIGNATURES) {
          if (sig.pattern.test(decoded) || sig.pattern.test(cookie.value)) {
            found.push({
              location: "cookie",
              name: cookie.name,
              value: cookie.value.substring(0, 100),
              format: sig.name,
              severity: sig.severity,
            });
          }
        }
      }
    }

    // Check URL parameters
    if (data.params) {
      for (const [name, value] of Object.entries(data.params)) {
        const decoded = tryDecode(value);
        for (const sig of SERIALIZATION_SIGNATURES) {
          if (sig.pattern.test(decoded) || sig.pattern.test(value)) {
            found.push({
              location: "parameter",
              name,
              value: value.substring(0, 100),
              format: sig.name,
              severity: sig.severity,
            });
          }
        }
      }
    }

    // Check headers
    if (data.headers) {
      for (const header of data.headers) {
        const decoded = tryDecode(header.value);
        for (const sig of SERIALIZATION_SIGNATURES) {
          if (sig.pattern.test(decoded) || sig.pattern.test(header.value)) {
            found.push({
              location: "header",
              name: header.name,
              value: header.value.substring(0, 100),
              format: sig.name,
              severity: sig.severity,
            });
          }
        }
      }
    }

    return found;
  }

  /**
   * Test a parameter/cookie with malformed serialized data to trigger errors.
   */
  async function testParameter(baseUrl, paramName, format, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      parameter: paramName,
      url: baseUrl,
      format,
      vulnerable: false,
      findings: [],
      tests: [],
    };

    const payloads = ERROR_PAYLOADS[format] || ERROR_PAYLOADS.php;
    const baseResp = await fetchBody(baseUrl);

    for (const payload of payloads) {
      if (_aborted) break;

      const url = new URL(baseUrl);
      url.searchParams.set(paramName, payload);

      const body = await fetchBody(url.toString());
      if (!body) continue;

      const test = { payload: payload.substring(0, 60), errorDetected: false };

      for (const pattern of ERROR_PATTERNS) {
        if (pattern.test(body) && (!baseResp || !pattern.test(baseResp))) {
          test.errorDetected = true;
          results.vulnerable = true;
          results.findings.push({
            severity: "high",
            category: "Insecure Deserialization",
            title: `Deserialization error triggered in parameter: ${paramName}`,
            description: `Sending malformed ${format} serialized data triggered a deserialization error, confirming the application processes serialized input.`,
            url: baseUrl,
            evidence: `Parameter: ${paramName}\nFormat: ${format}\nPayload: ${payload.substring(0, 80)}\nError pattern: ${pattern}`,
            module: "deserialization",
          });
          break;
        }
      }

      results.tests.push(test);
      if (results.vulnerable) break;
      await sleep(200);
    }

    _running = false;
    return results;
  }

  /**
   * Test a cookie for deserialization vulnerabilities.
   */
  async function testCookie(baseUrl, cookieName, format, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      cookie: cookieName,
      url: baseUrl,
      format,
      vulnerable: false,
      findings: [],
      tests: [],
    };

    const payloads = ERROR_PAYLOADS[format] || ERROR_PAYLOADS.php;
    const baseResp = await fetchBody(baseUrl);

    for (const payload of payloads) {
      if (_aborted) break;

      try {
        // Set the cookie and request the page
        await browser.cookies.set({
          url: baseUrl,
          name: cookieName,
          value: payload,
        });

        const body = await fetchBody(baseUrl);
        if (!body) continue;

        const test = { payload: payload.substring(0, 60), errorDetected: false };

        for (const pattern of ERROR_PATTERNS) {
          if (pattern.test(body) && (!baseResp || !pattern.test(baseResp))) {
            test.errorDetected = true;
            results.vulnerable = true;
            results.findings.push({
              severity: "high",
              category: "Insecure Deserialization",
              title: `Deserialization via cookie: ${cookieName}`,
              description: `The cookie ${cookieName} appears to contain ${format} serialized data that is processed server-side.`,
              url: baseUrl,
              evidence: `Cookie: ${cookieName}\nFormat: ${format}\nPayload triggered error: ${pattern}`,
              module: "deserialization",
            });
            break;
          }
        }

        results.tests.push(test);
        if (results.vulnerable) break;
      } catch (e) {}

      await sleep(200);
    }

    _running = false;
    return results;
  }

  function tryDecode(value) {
    // Try base64 decode
    try {
      return atob(value);
    } catch (e) {}
    // Try URL decode
    try {
      return decodeURIComponent(value);
    } catch (e) {}
    return value;
  }

  async function fetchBody(url) {
    try {
      const resp = await fetch(url, { credentials: "include", signal: AbortSignal.timeout(10000) });
      return await resp.text();
    } catch (e) {
      return null;
    }
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { detectSerialized, testParameter, testCookie, isRunning, abort, SERIALIZATION_SIGNATURES };
})();
