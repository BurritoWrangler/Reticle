/**
 * Reticle - Rate Limit Tester
 * Measures rate limiting on endpoints by sending rapid requests
 * and detecting when throttling kicks in.
 */

const RateLimitTester = (() => {
  let _running = false;
  let _aborted = false;

  /**
   * Test rate limiting on a URL.
   * @param {object} config - { url, method, headers, body, requestCount, delayMs, burstSize }
   */
  async function test(config) {
    _running = true;
    _aborted = false;

    const {
      url,
      method = "GET",
      headers = [],
      body = null,
      requestCount = 50,
      delayMs = 0,
      burstSize = 10,
    } = config;

    const results = {
      url,
      method,
      totalRequests: 0,
      responses: [],
      rateLimited: false,
      limitThreshold: null,
      limitType: null,
      findings: [],
      timing: { start: Date.now(), end: null },
    };

    let consecutiveBlocks = 0;
    let firstBlock = null;

    for (let i = 0; i < requestCount; i++) {
      if (_aborted) break;

      const start = performance.now();
      let status = 0;
      let responseHeaders = {};
      let blocked = false;

      try {
        const fetchHeaders = new Headers();
        headers.forEach((h) => fetchHeaders.set(h.name, h.value));

        const fetchOptions = {
          method,
          headers: fetchHeaders,
          credentials: "include",
          signal: AbortSignal.timeout(10000),
        };
        if (body && method !== "GET" && method !== "HEAD") {
          fetchOptions.body = body;
        }

        const resp = await fetch(url, fetchOptions);
        status = resp.status;
        resp.headers.forEach((value, name) => {
          responseHeaders[name.toLowerCase()] = value;
        });

        // Detect rate limiting
        if (status === 429 || status === 503) {
          blocked = true;
          consecutiveBlocks++;
          if (!firstBlock) firstBlock = i + 1;
        } else {
          consecutiveBlocks = 0;
        }
      } catch (e) {
        status = 0;
        if (e.name === "AbortError") {
          blocked = true;
          consecutiveBlocks++;
        }
      }

      const duration = Math.round(performance.now() - start);

      results.responses.push({
        index: i + 1,
        status,
        duration,
        blocked,
        rateLimitHeaders: extractRateLimitHeaders(responseHeaders),
      });
      results.totalRequests = i + 1;

      // If we hit 5 consecutive blocks, we've found the limit
      if (consecutiveBlocks >= 5 && !results.rateLimited) {
        results.rateLimited = true;
        results.limitThreshold = firstBlock;
        results.limitType = status === 429 ? "HTTP 429" : status === 503 ? "HTTP 503" : "Connection blocked";
      }

      if (delayMs > 0) await sleep(delayMs);

      // Add pause between bursts
      if (burstSize > 0 && (i + 1) % burstSize === 0) {
        await sleep(100);
      }
    }

    results.timing.end = Date.now();
    results.timing.duration = results.timing.end - results.timing.start;

    // Analyze results
    results.analysis = analyzeResults(results);

    // Generate findings
    if (!results.rateLimited) {
      results.findings.push({
        severity: "medium",
        category: "Missing Rate Limiting",
        title: `No rate limiting detected on ${method} ${new URL(url).pathname}`,
        description: `Sent ${results.totalRequests} requests with no throttling detected. This endpoint may be vulnerable to brute-force attacks.`,
        url,
        evidence: `Requests sent: ${results.totalRequests}\nAll returned HTTP 200\nNo rate limit headers detected`,
        module: "rate-limit",
      });
    }

    _running = false;
    return results;
  }

  /**
   * Test rate limiting with IP rotation simulation (different headers).
   */
  async function testWithBypass(config) {
    _running = true;
    _aborted = false;

    const results = {
      url: config.url,
      bypassAttempts: [],
    };

    // Common rate limit bypass headers
    const bypassHeaders = [
      { name: "X-Forwarded-For", value: `${randomIP()}` },
      { name: "X-Real-IP", value: `${randomIP()}` },
      { name: "X-Originating-IP", value: `${randomIP()}` },
      { name: "X-Client-IP", value: `${randomIP()}` },
      { name: "CF-Connecting-IP", value: `${randomIP()}` },
      { name: "True-Client-IP", value: `${randomIP()}` },
      { name: "X-Forwarded-Host", value: "localhost" },
    ];

    for (const bypassHeader of bypassHeaders) {
      if (_aborted) break;

      // Send a burst with the bypass header
      let successCount = 0;
      for (let i = 0; i < 10; i++) {
        if (_aborted) break;
        try {
          const resp = await fetch(config.url, {
            method: config.method || "GET",
            headers: { [bypassHeader.name]: bypassHeader.value + i },
            credentials: "include",
            signal: AbortSignal.timeout(5000),
          });
          if (resp.status === 200) successCount++;
        } catch (e) {}
      }

      results.bypassAttempts.push({
        header: bypassHeader.name,
        value: bypassHeader.value,
        successRate: successCount / 10,
        bypassed: successCount >= 8,
      });

      await sleep(500);
    }

    // Check if any bypass worked
    const bypassed = results.bypassAttempts.filter((a) => a.bypassed);
    if (bypassed.length > 0) {
      results.findings = [{
        severity: "medium",
        category: "Rate Limit Bypass",
        title: `Rate limiting bypassable via ${bypassed[0].header}`,
        description: `The rate limit can be bypassed by spoofing the ${bypassed[0].header} header.`,
        url: config.url,
        evidence: `Header: ${bypassed[0].header}\nSuccess rate with bypass: ${Math.round(bypassed[0].successRate * 100)}%`,
        module: "rate-limit",
      }];
    }

    _running = false;
    return results;
  }

  function extractRateLimitHeaders(headers) {
    const relevant = {};
    const keys = ["x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
                  "retry-after", "x-rate-limit-limit", "x-rate-limit-remaining"];
    for (const key of keys) {
      if (headers[key]) relevant[key] = headers[key];
    }
    return Object.keys(relevant).length > 0 ? relevant : null;
  }

  function analyzeResults(results) {
    const statuses = results.responses.map((r) => r.status);
    const durations = results.responses.map((r) => r.duration);
    const avgDuration = durations.reduce((a, b) => a + b, 0) / durations.length;

    // Check for progressive slowdown (sometimes servers slow down instead of blocking)
    const firstHalf = durations.slice(0, Math.floor(durations.length / 2));
    const secondHalf = durations.slice(Math.floor(durations.length / 2));
    const firstAvg = firstHalf.reduce((a, b) => a + b, 0) / firstHalf.length;
    const secondAvg = secondHalf.reduce((a, b) => a + b, 0) / secondHalf.length;
    const slowdown = secondAvg > firstAvg * 2;

    return {
      avgResponseTime: Math.round(avgDuration),
      statusDistribution: countBy(statuses),
      progressiveSlowdown: slowdown,
      slowdownFactor: slowdown ? (secondAvg / firstAvg).toFixed(1) : null,
      hasRateLimitHeaders: results.responses.some((r) => r.rateLimitHeaders),
    };
  }

  function countBy(arr) {
    const counts = {};
    arr.forEach((v) => { counts[v] = (counts[v] || 0) + 1; });
    return counts;
  }

  function randomIP() {
    return `${rand(1, 254)}.${rand(0, 255)}.${rand(0, 255)}.${rand(1, 254)}`;
  }

  function rand(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { test, testWithBypass, isRunning, abort };
})();
