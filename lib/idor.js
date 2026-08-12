/**
 * Reticle - IDOR (Insecure Direct Object Reference) Scanner
 * Tests for broken object-level authorization by swapping identifiers.
 * Compares responses between authorized and unauthorized access to resources.
 */

const IDORScanner = (() => {
  let _running = false;
  let _aborted = false;

  // Common ID parameter patterns
  const ID_PATTERNS = [
    /^id$/i, /^user_?id$/i, /^account_?id$/i, /^doc_?id$/i,
    /^file_?id$/i, /^order_?id$/i, /^invoice_?id$/i, /^report_?id$/i,
    /^profile_?id$/i, /^item_?id$/i, /^object_?id$/i, /^resource_?id$/i,
    /^uid$/i, /^pid$/i, /^oid$/i, /^ref$/i, /^num$/i, /^number$/i,
  ];

  // ID manipulation strategies
  const MANIPULATION_STRATEGIES = [
    { name: "Increment", transform: (id) => incrementId(id) },
    { name: "Decrement", transform: (id) => decrementId(id) },
    { name: "Zero", transform: () => "0" },
    { name: "One", transform: () => "1" },
    { name: "Large number", transform: () => "99999" },
    { name: "UUID manipulation", transform: (id) => manipulateUUID(id) },
    { name: "Negative", transform: (id) => "-" + id },
    { name: "String zero", transform: () => "00000000" },
  ];

  /**
   * Detect parameters that look like object IDs.
   */
  function detectIdParams(url) {
    const urlObj = new URL(url);
    const candidates = [];

    urlObj.searchParams.forEach((value, key) => {
      // Check against known ID param patterns
      const matchesPattern = ID_PATTERNS.some((p) => p.test(key));

      // Check if value looks like an ID (numeric, UUID, or short alphanumeric)
      const looksLikeId = /^\d+$/.test(value) ||
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value) ||
        /^[a-f0-9]{24}$/i.test(value) || // MongoDB ObjectId
        (/^[a-zA-Z0-9]{4,20}$/.test(value) && /\d/.test(value));

      if (matchesPattern || looksLikeId) {
        candidates.push({
          name: key,
          value,
          type: guessIdType(value),
          confidence: matchesPattern && looksLikeId ? "high" : "medium",
        });
      }
    });

    // Also check URL path segments
    const pathSegments = urlObj.pathname.split("/").filter(Boolean);
    pathSegments.forEach((segment, idx) => {
      if (/^\d+$/.test(segment) || /^[0-9a-f]{24}$/i.test(segment)) {
        candidates.push({
          name: `path[${idx}]`,
          value: segment,
          type: guessIdType(segment),
          confidence: "medium",
          inPath: true,
          pathIndex: idx,
        });
      }
    });

    return candidates;
  }

  /**
   * Test a specific parameter for IDOR.
   * @param {string} baseUrl - Original URL with the user's own resource ID
   * @param {string} paramName - Parameter containing the ID
   * @param {object} options - { alternateIds, cookies, secondSession }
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

    // Get authorized response (baseline - what the user normally sees)
    const authorizedResp = await fetchFull(baseUrl);
    if (!authorizedResp) { _running = false; return results; }

    // Generate alternative IDs
    const originalId = new URL(baseUrl).searchParams.get(paramName);
    if (!originalId) { _running = false; return results; }

    const alternateIds = options.alternateIds || generateAlternateIds(originalId);

    for (const altId of alternateIds) {
      if (_aborted) break;

      const testUrl = new URL(baseUrl);
      testUrl.searchParams.set(paramName, altId.value);

      const testResp = await fetchFull(testUrl.toString());
      if (!testResp) continue;

      const test = {
        originalId,
        altId: altId.value,
        strategy: altId.name,
        statusCode: testResp.status,
        sizeChange: testResp.body.length - authorizedResp.body.length,
      };

      // Analyze if we got someone else's data
      const analysis = analyzeIDORResponse(authorizedResp, testResp, altId.value);
      test.analysis = analysis;

      if (analysis.likelyIDOR) {
        results.vulnerable = true;
        results.findings.push({
          severity: "high",
          category: "Broken Object-Level Authorization (IDOR)",
          title: `IDOR in parameter: ${paramName}`,
          description: `Changing the ${paramName} parameter to another user's ID returned different valid data, suggesting missing authorization checks.`,
          url: baseUrl,
          evidence: `Parameter: ${paramName}\nOriginal ID: ${originalId}\nTest ID: ${altId.value} (${altId.name})\nIndicators: ${analysis.indicators.join(", ")}`,
          module: "idor",
        });
      }

      results.tests.push(test);
      if (results.vulnerable && !options.exhaustive) break;
      await sleep(300);
    }

    _running = false;
    return results;
  }

  /**
   * Analyze whether a response indicates IDOR (got another user's data).
   */
  function analyzeIDORResponse(authorizedResp, testResp, testId) {
    const indicators = [];
    let likelyIDOR = false;

    // If we got 200 with different content (not a generic error)
    if (testResp.status === 200 && authorizedResp.status === 200) {
      const sizeDiff = Math.abs(testResp.body.length - authorizedResp.body.length);

      // Different content that's not just an error page
      if (testResp.body !== authorizedResp.body && sizeDiff < authorizedResp.body.length * 2) {
        // Check it's not an error/empty response
        if (testResp.body.length > 50 && !/error|not found|denied|forbidden/i.test(testResp.body.substring(0, 200))) {
          indicators.push("Different valid data returned");
          likelyIDOR = true;
        }
      }

      // Test ID appears in response (confirms data belongs to that ID)
      if (testResp.body.includes(testId)) {
        indicators.push("Test ID appears in response data");
        likelyIDOR = true;
      }

      // JSON response with data fields
      try {
        const json = JSON.parse(testResp.body);
        if (json && typeof json === "object" && Object.keys(json).length > 2) {
          if (!json.error && !json.message) {
            indicators.push("Valid JSON object returned");
            likelyIDOR = true;
          }
        }
      } catch (e) {}
    }

    // If original gives 200 but test gives 403/401, that's proper auth (NOT vulnerable)
    if (testResp.status === 403 || testResp.status === 401) {
      indicators.push("Access properly denied");
      likelyIDOR = false;
    }

    // If test gives same status and size as original, might just be same data
    if (testResp.status === authorizedResp.status &&
        Math.abs(testResp.body.length - authorizedResp.body.length) < 10) {
      indicators.push("Response identical to authorized (may be same data or generic)");
      likelyIDOR = false;
    }

    return { likelyIDOR, indicators };
  }

  function generateAlternateIds(originalId) {
    const ids = [];
    for (const strategy of MANIPULATION_STRATEGIES) {
      const transformed = strategy.transform(originalId);
      if (transformed && transformed !== originalId) {
        ids.push({ value: transformed, name: strategy.name });
      }
    }
    return ids;
  }

  function incrementId(id) {
    if (/^\d+$/.test(id)) return String(parseInt(id) + 1);
    // Increment last numeric portion
    return id.replace(/(\d+)(?!.*\d)/, (m) => String(parseInt(m) + 1));
  }

  function decrementId(id) {
    if (/^\d+$/.test(id)) {
      const n = parseInt(id) - 1;
      return n >= 0 ? String(n) : "0";
    }
    return id.replace(/(\d+)(?!.*\d)/, (m) => String(Math.max(0, parseInt(m) - 1)));
  }

  function manipulateUUID(id) {
    if (/^[0-9a-f]{8}-/i.test(id)) {
      // Change last character
      const chars = "0123456789abcdef";
      const lastChar = id[id.length - 1];
      const nextChar = chars[(chars.indexOf(lastChar.toLowerCase()) + 1) % 16];
      return id.slice(0, -1) + nextChar;
    }
    return null;
  }

  function guessIdType(value) {
    if (/^\d+$/.test(value)) return "numeric";
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return "uuid";
    if (/^[a-f0-9]{24}$/i.test(value)) return "objectid";
    return "alphanumeric";
  }

  async function fetchFull(url) {
    try {
      const resp = await fetch(url, { credentials: "include", signal: AbortSignal.timeout(10000) });
      const body = await resp.text();
      return { status: resp.status, body };
    } catch (e) {
      return null;
    }
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { detectIdParams, testParameter, isRunning, abort, ID_PATTERNS };
})();
