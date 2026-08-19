/**
 * Reticle - GraphQL-Specific Attack Module
 * Tests for query batching abuse, deep nesting DoS, field suggestion enumeration,
 * alias-based rate limit bypass, and introspection when disabled.
 *
 * Severity alignment:
 * - Introspection enabled: Medium (CWE-200, CVSS ~5.3) - schema exposure
 * - Deep nesting DoS: Medium (CWE-400, CVSS ~5.3) - resource exhaustion
 * - Alias rate limit bypass: Medium (CWE-799, CVSS ~5.3) - auth bypass
 * - Batching abuse: Medium (CWE-799) - rate limit bypass
 * - Field suggestion enum: Low (CWE-200) - info disclosure
 */

const GraphQLAttacks = (() => {
  let _running = false;
  let _aborted = false;

  /**
   * Comprehensive GraphQL security test.
   * @param {string} url - GraphQL endpoint URL
   * @param {object} options - { headers, testDoS, maxDepth }
   */
  async function testEndpoint(url, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      url,
      findings: [],
      tests: [],
    };

    // ── Test 1: Introspection ──
    const introspection = await testIntrospection(url, options.headers);
    results.tests.push({ name: "Introspection", ...introspection });

    if (introspection.enabled) {
      results.findings.push({
        severity: "medium", // CWE-200
        category: "GraphQL Introspection Enabled",
        title: "GraphQL introspection reveals full schema",
        description: "Introspection is enabled, exposing all types, queries, mutations, and their arguments. This provides an attacker with a complete map of the API attack surface.",
        url,
        evidence: `Types discovered: ${introspection.typeCount}\nQuery type: ${introspection.queryType || "Query"}\nMutation type: ${introspection.mutationType || "none"}`,
        module: "graphql-attacks",
      });
    }

    if (_aborted) { _running = false; return results; }

    // ── Test 2: Field suggestion enumeration (when introspection is disabled) ──
    if (!introspection.enabled) {
      const suggestions = await testFieldSuggestions(url, options.headers);
      results.tests.push({ name: "Field Suggestions", ...suggestions });

      if (suggestions.found.length > 0) {
        results.findings.push({
          severity: "low", // CWE-200
          category: "GraphQL Field Enumeration",
          title: "GraphQL field suggestions reveal schema despite disabled introspection",
          description: "Even with introspection disabled, the server provides field name suggestions in error messages, allowing gradual schema enumeration.",
          url,
          evidence: `Discovered fields via suggestions:\n${suggestions.found.slice(0, 10).map((f) => `  ${f.query} → suggested: ${f.suggestions.join(", ")}`).join("\n")}`,
          module: "graphql-attacks",
        });
      }
    }

    if (_aborted) { _running = false; return results; }

    // ── Test 3: Query batching ──
    const batching = await testBatching(url, options.headers);
    results.tests.push({ name: "Batching", ...batching });

    if (batching.supported) {
      results.findings.push({
        severity: "medium", // CWE-799
        category: "GraphQL Batching Abuse",
        title: "GraphQL query batching enabled",
        description: "The endpoint accepts batched queries (array of operations). Attackers can send multiple mutations in a single request to bypass per-request rate limiting on operations like login, password reset, or OTP verification.",
        url,
        evidence: `Batch of ${batching.batchSize} queries accepted\nAll returned results in single response`,
        module: "graphql-attacks",
      });
    }

    if (_aborted) { _running = false; return results; }

    // ── Test 4: Alias-based rate limit bypass ──
    const aliases = await testAliasBypass(url, options.headers);
    results.tests.push({ name: "Alias Bypass", ...aliases });

    if (aliases.bypassed) {
      results.findings.push({
        severity: "medium", // CWE-799
        category: "GraphQL Alias Rate Limit Bypass",
        title: "Rate limiting bypassable via GraphQL aliases",
        description: "A single request with multiple aliased queries executes the same operation N times. This bypasses per-request rate limiting on sensitive operations like authentication.",
        url,
        evidence: `${aliases.aliasCount} aliased operations executed in single request\nAll returned valid responses`,
        module: "graphql-attacks",
      });
    }

    if (_aborted) { _running = false; return results; }

    // ── Test 5: Deep nesting DoS ──
    if (options.testDoS !== false) {
      const nesting = await testDeepNesting(url, options.headers, options.maxDepth || 10);
      results.tests.push({ name: "Deep Nesting", ...nesting });

      if (nesting.vulnerable) {
        results.findings.push({
          severity: "medium", // CWE-400
          category: "GraphQL Depth Limit Missing",
          title: "GraphQL accepts deeply nested queries (DoS risk)",
          description: `The server accepts queries with ${nesting.maxAccepted} levels of nesting without rejection. Deeply nested queries can cause exponential resource consumption and denial of service.`,
          url,
          evidence: `Max depth accepted: ${nesting.maxAccepted}\nNo query depth limit enforced\nResponse time at max depth: ${nesting.maxDuration}ms`,
          module: "graphql-attacks",
        });
      }
    }

    _running = false;
    return results;
  }

  /**
   * Test if introspection is enabled.
   */
  async function testIntrospection(url, headers) {
    const query = `{__schema{queryType{name}mutationType{name}types{name kind fields{name}}}}`;
    const resp = await sendQuery(url, query, headers);

    if (resp && resp.data && resp.data.__schema) {
      const schema = resp.data.__schema;
      const types = (schema.types || []).filter((t) => !t.name.startsWith("__"));
      return {
        enabled: true,
        typeCount: types.length,
        queryType: schema.queryType?.name,
        mutationType: schema.mutationType?.name,
        types: types.map((t) => t.name),
      };
    }

    return { enabled: false };
  }

  /**
   * Enumerate fields via suggestion messages in errors.
   */
  async function testFieldSuggestions(url, headers) {
    const result = { found: [] };
    const testFields = [
      "user", "users", "admin", "me", "profile", "account",
      "login", "register", "password", "token", "secret",
      "order", "payment", "transaction", "config", "setting",
    ];

    for (const field of testFields) {
      if (_aborted) break;

      // Query a deliberately wrong field to trigger suggestions
      const query = `{${field}_DOESNOTEXIST_xyz}`;
      const resp = await sendQuery(url, query, headers);

      if (resp && resp.errors) {
        for (const error of resp.errors) {
          const msg = error.message || "";
          // Look for "Did you mean" suggestions
          const suggestions = msg.match(/[Dd]id you mean ["']?([^"'?]+)["']?/g);
          if (suggestions) {
            const cleaned = suggestions.map((s) =>
              s.replace(/[Dd]id you mean ["']?/, "").replace(/["']?\??$/, "").trim()
            );
            if (cleaned.length > 0) {
              result.found.push({ query: field, suggestions: cleaned });
            }
          }
          // Also check for "Cannot query field" with suggestion
          const fieldMatch = msg.match(/Cannot query field ["'](\w+)["'].*?[Dd]id you mean ["'](\w+)["']/);
          if (fieldMatch) {
            result.found.push({ query: field, suggestions: [fieldMatch[2]] });
          }
        }
      }

      await sleep(200);
    }

    return result;
  }

  /**
   * Test if query batching is supported.
   */
  async function testBatching(url, headers) {
    const batch = [
      { query: "{__typename}" },
      { query: "{__typename}" },
      { query: "{__typename}" },
    ];

    try {
      const fetchHeaders = new Headers();
      fetchHeaders.set("Content-Type", "application/json");
      (headers || []).forEach((h) => fetchHeaders.set(h.name, h.value));

      const resp = await fetch(url, {
        method: "POST",
        headers: fetchHeaders,
        body: JSON.stringify(batch),
        credentials: "include",
        signal: AbortSignal.timeout(8000),
      });

      const body = await resp.json();

      if (Array.isArray(body) && body.length === batch.length) {
        return { supported: true, batchSize: batch.length };
      }
    } catch (e) {}

    return { supported: false };
  }

  /**
   * Test alias-based rate limit bypass.
   * Sends one request with N aliased identical operations.
   */
  async function testAliasBypass(url, headers) {
    const aliasCount = 10;
    const aliases = Array.from({ length: aliasCount }, (_, i) => `a${i}: __typename`).join("\n");
    const query = `{${aliases}}`;

    const resp = await sendQuery(url, query, headers);

    if (resp && resp.data) {
      const keys = Object.keys(resp.data);
      if (keys.length >= aliasCount) {
        return { bypassed: true, aliasCount: keys.length };
      }
    }

    return { bypassed: false, aliasCount: 0 };
  }

  /**
   * Test for missing query depth limits.
   */
  async function testDeepNesting(url, headers, maxDepth) {
    let maxAccepted = 0;
    let maxDuration = 0;

    for (let depth = 3; depth <= maxDepth; depth++) {
      if (_aborted) break;

      // Build a nested query: { __typename a: __typename { __typename ... } }
      // Since we don't know the schema, use __type which allows nesting
      let query = "{ __typename ";
      for (let i = 0; i < depth; i++) {
        query += `d${i}: __type(name: "Query") { name fields { name type { name fields { name `;
      }
      for (let i = 0; i < depth; i++) {
        query += "} } } } ";
      }
      query += "}";

      const start = performance.now();
      const resp = await sendQuery(url, query, headers);
      const duration = Math.round(performance.now() - start);

      if (resp && !resp.errors?.some((e) => /depth|complexity|too complex/i.test(e.message || ""))) {
        maxAccepted = depth;
        maxDuration = duration;
      } else {
        break; // Depth limit hit
      }

      await sleep(200);
    }

    return {
      vulnerable: maxAccepted >= maxDepth - 1, // Accepted near max = no limit
      maxAccepted,
      maxDuration,
    };
  }

  /**
   * Send a GraphQL query and return parsed response.
   */
  async function sendQuery(url, query, extraHeaders) {
    try {
      const headers = new Headers();
      headers.set("Content-Type", "application/json");
      (extraHeaders || []).forEach((h) => headers.set(h.name, h.value));

      const resp = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify({ query }),
        credentials: "include",
        signal: AbortSignal.timeout(10000),
      });

      return await resp.json();
    } catch (e) {
      return null;
    }
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { testEndpoint, testIntrospection, testFieldSuggestions, testBatching, testAliasBypass, testDeepNesting, isRunning, abort };
})();
