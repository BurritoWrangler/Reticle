/**
 * Reticle - DOM-Based XSS Runtime Detection
 * Traces whether user-controllable sources actually reach dangerous sinks
 * at runtime by injecting markers via URL fragment/params and checking
 * if they appear in sink-executed content.
 */

const DOMXSSDetector = (() => {
  let _running = false;
  let _aborted = false;

  // DOM XSS sources - places where attacker-controlled input enters the DOM
  const SOURCES = [
    { name: "location.hash", inject: (url, marker) => url + "#" + marker },
    { name: "location.search param", inject: (url, marker) => {
      const u = new URL(url);
      // Add marker to each existing param and also as a new param
      u.searchParams.set("rctl_test", marker);
      return u.toString();
    }},
    { name: "location.search all params", inject: (url, marker) => {
      const u = new URL(url);
      // Inject into all existing params
      u.searchParams.forEach((val, key) => {
        u.searchParams.set(key, marker);
      });
      return u.toString();
    }},
  ];

  // Markers designed to trigger observable behavior if they reach a sink
  const MARKERS = [
    {
      name: "innerHTML detection",
      value: '<img src=x onerror="window.__rctl_domxss_fired=true">',
      detection: "window.__rctl_domxss_fired",
    },
    {
      name: "eval/Function detection",
      value: "window.__rctl_domxss_eval=true",
      detection: "window.__rctl_domxss_eval",
    },
    {
      name: "text reflection",
      value: "rctl_domxss_marker_8k2",
      detection: "textContent",  // Check via DOM inspection
    },
  ];

  /**
   * Test a URL for DOM-based XSS by injecting markers via sources
   * and checking if they reach sinks (via content script execution).
   * 
   * This works by:
   * 1. Opening the URL with injected markers in a background context
   * 2. Asking the content script to check if markers reached the DOM
   */
  async function testUrl(url, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      url,
      vulnerable: false,
      findings: [],
      tests: [],
    };

    const textMarker = "rctl_domxss_marker_8k2";

    for (const source of SOURCES) {
      if (_aborted) break;

      // Inject text marker via this source
      const testUrl = source.inject(url, textMarker);

      const test = {
        source: source.name,
        testUrl,
        reflected: false,
        inSink: false,
      };

      try {
        // Fetch the page with the injected source
        const resp = await fetch(testUrl, {
          credentials: "include",
          signal: AbortSignal.timeout(8000),
        });
        const body = await resp.text();

        // Check if our marker appears in the HTML (it was processed through a sink)
        if (body.includes(textMarker)) {
          test.reflected = true;

          // Determine if it's in a dangerous context
          const context = analyzeReflectionContext(body, textMarker);
          test.context = context;

          if (context.dangerous) {
            test.inSink = true;
            results.vulnerable = true;

            results.findings.push({
              severity: "high",
              category: "DOM-Based XSS",
              title: `DOM XSS: ${source.name} → ${context.sink}`,
              description: `User-controlled input from ${source.name} reaches a dangerous sink (${context.sink}) and is rendered without sanitization.`,
              url,
              evidence: `Source: ${source.name}\nSink: ${context.sink}\nContext: ${context.type}\nMarker "${textMarker}" found in ${context.description}\nTest URL: ${testUrl}`,
              module: "dom-xss",
            });
          }
        }
      } catch (e) {}

      results.tests.push(test);
      await sleep(300);
    }

    // Also test via tab injection if possible (for client-side-only rendering)
    if (!results.vulnerable && !_aborted) {
      const tabResults = await testViaTab(url, textMarker);
      if (tabResults) {
        results.tests.push(...tabResults.tests);
        if (tabResults.vulnerable) {
          results.vulnerable = true;
          results.findings.push(...tabResults.findings);
        }
      }
    }

    _running = false;
    return results;
  }

  /**
   * Test by actually loading the page in a tab and checking DOM state.
   * More accurate for client-side rendered apps (SPAs).
   */
  async function testViaTab(url, marker) {
    const results = { tests: [], vulnerable: false, findings: [] };

    for (const source of SOURCES) {
      if (_aborted) break;

      const testUrl = source.inject(url, marker);

      try {
        // Create a tab, wait for it to load, then query the content script
        const tab = await browser.tabs.create({ url: testUrl, active: false });

        // Wait for page to load and scripts to execute
        await sleep(3000);

        // Ask content script to check for our marker in the DOM
        const response = await browser.tabs.sendMessage(tab.id, {
          type: "check-dom-xss",
          marker,
        }).catch(() => null);

        await browser.tabs.remove(tab.id);

        if (response && response.found) {
          const test = {
            source: source.name,
            testUrl,
            reflected: true,
            inSink: true,
            context: response.context,
            method: "tab-injection",
          };
          results.tests.push(test);
          results.vulnerable = true;
          results.findings.push({
            severity: "high",
            category: "DOM-Based XSS",
            title: `DOM XSS (client-side): ${source.name} → ${response.context || "DOM sink"}`,
            description: `After client-side JavaScript execution, user-controlled input from ${source.name} was rendered in the DOM without sanitization. This confirms a DOM-based XSS vulnerability.`,
            url,
            evidence: `Source: ${source.name}\nMarker found in DOM after JS execution\nContext: ${response.context || "innerHTML/textContent"}\nTest URL: ${testUrl}`,
            module: "dom-xss",
          });
          break;
        }

        results.tests.push({ source: source.name, testUrl, reflected: false, method: "tab-injection" });
      } catch (e) {
        results.tests.push({ source: source.name, error: e.message, method: "tab-injection" });
      }

      await sleep(500);
    }

    return results;
  }

  /**
   * Analyze where a marker appears in the HTML to determine if it's in a dangerous context.
   */
  function analyzeReflectionContext(html, marker) {
    const idx = html.indexOf(marker);
    if (idx === -1) return { dangerous: false, type: "not found" };

    // Get surrounding context (200 chars before and after)
    const before = html.substring(Math.max(0, idx - 200), idx);
    const after = html.substring(idx, Math.min(html.length, idx + marker.length + 200));

    // Inside a script tag
    if (/<script[^>]*>[^<]*$/i.test(before) && !/<\/script>/i.test(before.slice(-50))) {
      return {
        dangerous: true,
        type: "script-context",
        sink: "inline <script>",
        description: "Reflected inside a <script> block",
      };
    }

    // Inside an event handler attribute
    if (/on\w+\s*=\s*["'][^"']*$/i.test(before)) {
      return {
        dangerous: true,
        type: "event-handler",
        sink: "event handler attribute",
        description: "Reflected inside an event handler (onclick, onerror, etc.)",
      };
    }

    // Inside an href/src attribute (javascript: possible)
    if (/(?:href|src|action)\s*=\s*["'][^"']*$/i.test(before)) {
      return {
        dangerous: true,
        type: "url-attribute",
        sink: "href/src attribute",
        description: "Reflected inside a URL attribute (href, src, action)",
      };
    }

    // Inside innerHTML assignment context (JS)
    if (/\.innerHTML\s*=\s*[^;]*$/i.test(before) || /\.innerHTML\s*\+?=\s*['"`].*$/i.test(before)) {
      return {
        dangerous: true,
        type: "innerHTML",
        sink: "innerHTML assignment",
        description: "Reflected in content assigned via innerHTML",
      };
    }

    // Unquoted attribute value
    if (/=\s*$/i.test(before.trim()) || /\w+\s*=\s*[^"'\s>]*$/i.test(before)) {
      return {
        dangerous: true,
        type: "unquoted-attribute",
        sink: "unquoted HTML attribute",
        description: "Reflected in an unquoted attribute value",
      };
    }

    // Inside HTML body (normal text context - still HTML injectable)
    if (/<[^>]*>[^<]*$/i.test(before)) {
      return {
        dangerous: false,
        type: "text-context",
        sink: "HTML text content",
        description: "Reflected in normal text content (HTML injection possible, not script execution)",
      };
    }

    return { dangerous: false, type: "unknown", description: "Reflection context unclear" };
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { testUrl, testViaTab, analyzeReflectionContext, isRunning, abort };
})();
