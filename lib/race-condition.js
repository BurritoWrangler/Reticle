/**
 * Reticle - Race Condition (TOCTOU) Testing
 * Sends identical requests simultaneously to detect double-spend,
 * double-vote, duplicate creation, and other time-of-check/time-of-use bugs.
 *
 * Severity: High (CWE-362, CVSS ~7.5) - can lead to financial loss, data corruption
 */

const RaceConditionTester = (() => {
  let _running = false;
  let _aborted = false;

  /**
   * Send N identical requests simultaneously and compare responses.
   * @param {object} request - { method, url, headers, body }
   * @param {object} options - { concurrency, rounds, delayBetweenRounds }
   */
  async function test(request, options = {}) {
    _running = true;
    _aborted = false;

    const concurrency = options.concurrency || 10;
    const rounds = options.rounds || 3;
    const delayBetweenRounds = options.delayBetweenRounds || 2000;

    const results = {
      url: request.url,
      method: request.method || "POST",
      concurrency,
      rounds: [],
      vulnerable: false,
      findings: [],
    };

    for (let round = 0; round < rounds; round++) {
      if (_aborted) break;

      const roundResults = await sendBurst(request, concurrency);
      results.rounds.push(roundResults);

      // Analyze for race condition indicators
      const analysis = analyzeRound(roundResults);
      if (analysis.suspicious) {
        results.vulnerable = true;
      }

      if (round < rounds - 1) {
        await sleep(delayBetweenRounds);
      }
    }

    // Generate findings
    if (results.vulnerable) {
      const successCount = results.rounds.reduce((sum, r) => sum + r.filter((x) => x.success).length, 0);
      results.findings.push({
        severity: "high", // CWE-362
        category: "Race Condition (TOCTOU)",
        title: `Race condition: multiple successful responses to concurrent requests`,
        description: `Sending ${concurrency} simultaneous identical requests resulted in multiple successes where only one should be allowed. This indicates a time-of-check/time-of-use vulnerability that could enable double-spending, duplicate actions, or resource exhaustion.`,
        url: request.url,
        evidence: `Concurrency: ${concurrency}\nRounds: ${rounds}\nMultiple 2xx responses observed in burst\nTotal successes across rounds: ${successCount}`,
        module: "race-condition",
      });
    }

    _running = false;
    return results;
  }

  /**
   * Send a burst of concurrent identical requests.
   */
  async function sendBurst(request, count) {
    const promises = [];

    for (let i = 0; i < count; i++) {
      promises.push(sendSingle(request, i));
    }

    return Promise.all(promises);
  }

  async function sendSingle(request, index) {
    const start = performance.now();
    try {
      const headers = new Headers();
      (request.headers || []).forEach((h) => headers.set(h.name, h.value));

      const opts = {
        method: request.method || "POST",
        headers,
        credentials: "include",
        signal: AbortSignal.timeout(15000),
      };

      if (request.body && opts.method !== "GET" && opts.method !== "HEAD") {
        opts.body = request.body;
      }

      const resp = await fetch(request.url, opts);
      const body = await resp.text();
      const duration = Math.round(performance.now() - start);

      return {
        index,
        status: resp.status,
        size: body.length,
        duration,
        success: resp.status >= 200 && resp.status < 300,
        body: body.substring(0, 500),
        error: null,
      };
    } catch (e) {
      return {
        index,
        status: 0,
        size: 0,
        duration: Math.round(performance.now() - start),
        success: false,
        body: "",
        error: e.message,
      };
    }
  }

  /**
   * Analyze a round of concurrent responses for race condition indicators.
   */
  function analyzeRound(responses) {
    const successes = responses.filter((r) => r.success);
    const failures = responses.filter((r) => !r.success);

    // Multiple successes where we'd expect at most one = suspicious
    const suspicious = successes.length > 1;

    // Check if responses differ (different IDs created, etc.)
    const uniqueBodies = new Set(successes.map((r) => r.body));
    const differentResponses = uniqueBodies.size > 1;

    return {
      suspicious,
      successCount: successes.length,
      failureCount: failures.length,
      differentResponses,
      avgDuration: responses.reduce((s, r) => s + r.duration, 0) / responses.length,
    };
  }

  /**
   * Test a specific scenario: coupon/discount code redemption.
   */
  async function testRedemption(url, body, options = {}) {
    return test({ method: "POST", url, body, headers: options.headers || [] }, {
      concurrency: options.concurrency || 10,
      rounds: 2,
    });
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { test, testRedemption, isRunning, abort };
})();
