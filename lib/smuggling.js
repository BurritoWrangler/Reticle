/**
 * Reticle - HTTP Request Smuggling Detection
 * Tests for CL.TE and TE.CL desync between front-end and back-end servers.
 * Uses timing-based detection to avoid destructive side effects.
 */

const HTTPSmuggling = (() => {
  let _running = false;
  let _aborted = false;

  /**
   * Test for CL.TE smuggling (front-end uses Content-Length, back-end uses Transfer-Encoding).
   * Technique: Send a request where CL says body is short, but TE chunked body is longer.
   * If the back-end uses TE, it will wait for the rest of the chunked data → timeout/delay.
   */
  async function testCLTE(url, options = {}) {
    _running = true;
    const results = { type: "CL.TE", url, vulnerable: false, tests: [] };

    // First establish baseline timing
    const baseline = await getBaseline(url, 3);
    if (!baseline) { _running = false; return results; }

    const threshold = baseline.mean + 4000; // 4s above baseline

    // CL.TE probe: CL says 4 bytes, but body has a chunked 0\r\n\r\n followed by more data
    // If back-end uses TE, it processes the chunked body and the trailing 'X' starts a new request
    // that will likely timeout waiting for more data
    const probes = [
      {
        name: "CL.TE basic",
        headers: {
          "Content-Length": "4",
          "Transfer-Encoding": "chunked",
        },
        body: "1\r\nZ\r\nQ",
      },
      {
        name: "CL.TE with tab obfuscation",
        headers: {
          "Content-Length": "4",
          "Transfer-Encoding": "\tchunked",
        },
        body: "1\r\nZ\r\nQ",
      },
      {
        name: "CL.TE newline obfuscation",
        headers: {
          "Content-Length": "6",
          "Transfer-Encoding": "chunked",
        },
        body: "0\r\n\r\nX",
      },
    ];

    for (const probe of probes) {
      if (_aborted) break;

      const start = performance.now();
      try {
        await fetch(url, {
          method: "POST",
          headers: probe.headers,
          body: probe.body,
          signal: AbortSignal.timeout(12000),
          credentials: "include",
        });
      } catch (e) {}
      const duration = performance.now() - start;

      const test = {
        name: probe.name,
        duration: Math.round(duration),
        baseline: Math.round(baseline.mean),
        delayed: duration >= threshold,
      };

      if (test.delayed) {
        // Confirm
        await sleep(1000);
        const confirmStart = performance.now();
        try {
          await fetch(url, {
            method: "POST",
            headers: probe.headers,
            body: probe.body,
            signal: AbortSignal.timeout(12000),
            credentials: "include",
          });
        } catch (e) {}
        const confirmDuration = performance.now() - confirmStart;

        if (confirmDuration >= threshold) {
          test.confirmed = true;
          results.vulnerable = true;
        }
      }

      results.tests.push(test);
      if (results.vulnerable) break;
      await sleep(500);
    }

    _running = false;
    return results;
  }

  /**
   * Test for TE.CL smuggling (front-end uses Transfer-Encoding, back-end uses Content-Length).
   */
  async function testTECL(url, options = {}) {
    _running = true;
    const results = { type: "TE.CL", url, vulnerable: false, tests: [] };

    const baseline = await getBaseline(url, 3);
    if (!baseline) { _running = false; return results; }

    const threshold = baseline.mean + 4000;

    // TE.CL probe: chunked body that ends properly for TE, but CL is longer
    const probes = [
      {
        name: "TE.CL basic",
        headers: {
          "Content-Length": "100",
          "Transfer-Encoding": "chunked",
        },
        body: "0\r\n\r\n",
      },
      {
        name: "TE.CL with payload",
        headers: {
          "Content-Length": "50",
          "Transfer-Encoding": "chunked",
        },
        body: "0\r\n\r\nGET /404 HTTP/1.1\r\nHost: x\r\n\r\n",
      },
    ];

    for (const probe of probes) {
      if (_aborted) break;

      const start = performance.now();
      try {
        await fetch(url, {
          method: "POST",
          headers: probe.headers,
          body: probe.body,
          signal: AbortSignal.timeout(12000),
          credentials: "include",
        });
      } catch (e) {}
      const duration = performance.now() - start;

      const test = {
        name: probe.name,
        duration: Math.round(duration),
        baseline: Math.round(baseline.mean),
        delayed: duration >= threshold,
      };

      if (test.delayed) {
        await sleep(1000);
        const confirmStart = performance.now();
        try {
          await fetch(url, {
            method: "POST",
            headers: probe.headers,
            body: probe.body,
            signal: AbortSignal.timeout(12000),
            credentials: "include",
          });
        } catch (e) {}
        const confirmDuration = performance.now() - confirmStart;

        if (confirmDuration >= threshold) {
          test.confirmed = true;
          results.vulnerable = true;
        }
      }

      results.tests.push(test);
      if (results.vulnerable) break;
      await sleep(500);
    }

    _running = false;
    return results;
  }

  /**
   * Test for TE.TE smuggling (both use TE but one can be tricked with obfuscation).
   */
  async function testTETE(url) {
    _running = true;
    const results = { type: "TE.TE", url, vulnerable: false, tests: [] };

    // TE obfuscation techniques
    const obfuscations = [
      { name: "Space before colon", header: "Transfer-Encoding : chunked" },
      { name: "Tab in value", header: "Transfer-Encoding: \tchunked" },
      { name: "Newline in value", header: "Transfer-Encoding: chunked\r\nX: " },
      { name: "Capitalization", header: "Transfer-encoding: chunked" },
      { name: "Double TE", header: "Transfer-Encoding: chunked, identity" },
    ];

    for (const obf of obfuscations) {
      if (_aborted) break;

      try {
        const resp = await fetch(url, {
          method: "POST",
          headers: {
            "Transfer-Encoding": obf.header.split(": ")[1] || "chunked",
            "Content-Length": "5",
          },
          body: "0\r\n\r\n",
          signal: AbortSignal.timeout(8000),
          credentials: "include",
        });

        results.tests.push({
          name: obf.name,
          statusCode: resp.status,
          processed: resp.status !== 400,
        });
      } catch (e) {
        results.tests.push({ name: obf.name, error: true });
      }

      await sleep(300);
    }

    _running = false;
    return results;
  }

  /**
   * Full smuggling test suite.
   */
  async function testAll(url) {
    _running = true;
    _aborted = false;

    const results = {
      url,
      clte: null,
      tecl: null,
      tete: null,
      vulnerable: false,
      findings: [],
    };

    results.clte = await testCLTE(url);
    if (results.clte.vulnerable) {
      results.vulnerable = true;
      results.findings.push({
        severity: "critical",
        category: "HTTP Request Smuggling",
        title: "CL.TE request smuggling detected",
        description: "Front-end uses Content-Length while back-end uses Transfer-Encoding. This allows smuggling requests past the front-end.",
        url,
        evidence: `Type: CL.TE\nConfirmed via timing-based detection`,
        module: "smuggling",
      });
    }

    if (!_aborted) {
      results.tecl = await testTECL(url);
      if (results.tecl.vulnerable) {
        results.vulnerable = true;
        results.findings.push({
          severity: "critical",
          category: "HTTP Request Smuggling",
          title: "TE.CL request smuggling detected",
          description: "Front-end uses Transfer-Encoding while back-end uses Content-Length. This allows smuggling requests past the front-end.",
          url,
          evidence: `Type: TE.CL\nConfirmed via timing-based detection`,
          module: "smuggling",
        });
      }
    }

    if (!_aborted) {
      results.tete = await testTETE(url);
    }

    _running = false;
    return results;
  }

  async function getBaseline(url, samples) {
    const times = [];
    for (let i = 0; i < samples; i++) {
      const start = performance.now();
      try {
        await fetch(url, { method: "POST", body: "x=1", credentials: "include", signal: AbortSignal.timeout(8000) });
      } catch (e) {}
      times.push(performance.now() - start);
      await sleep(200);
    }
    if (times.length === 0) return null;
    return { mean: times.reduce((a, b) => a + b, 0) / times.length, times };
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { testCLTE, testTECL, testTETE, testAll, isRunning, abort };
})();
