/**
 * Reticle - Server-Side Template Injection (SSTI) Detection
 * Tests parameters for template injection across multiple template engines.
 * Uses mathematical expressions to confirm code execution without side effects.
 */

const SSTIInjection = (() => {
  let _running = false;
  let _aborted = false;

  // Polyglot detection payloads - mathematical expressions that evaluate differently
  // in template engines vs being echoed as text
  const DETECTION_PAYLOADS = [
    // Jinja2 / Twig / Django
    { payload: "{{7*7}}", expected: "49", engine: "Jinja2/Twig/Django" },
    { payload: "{{7*'7'}}", expected: "7777777", engine: "Jinja2 (string multiplication)" },
    { payload: "${7*7}", expected: "49", engine: "FreeMarker/Mako/EL" },
    { payload: "#{7*7}", expected: "49", engine: "Ruby ERB / Java EL" },
    { payload: "<%= 7*7 %>", expected: "49", engine: "ERB/EJS/JSP" },
    { payload: "{7*7}", expected: "49", engine: "Smarty" },
    { payload: "{{= 7*7}}", expected: "49", engine: "Handlebars variant" },
    { payload: "#set($x=7*7)${x}", expected: "49", engine: "Velocity" },
    { payload: "{{7*7}}", expected: "49", engine: "Generic" },
    { payload: "${7*7}", expected: "49", engine: "Generic EL" },

    // More specific detection
    { payload: "{{7*'7'}}", expected: "7777777", engine: "Jinja2" },
    { payload: "{{config}}", expected: null, engine: "Flask/Jinja2", pattern: /Config|SECRET/ },
    { payload: "{{self}}", expected: null, engine: "Jinja2", pattern: /TemplateReference|Undefined/ },
    { payload: "${class.getClass()}", expected: null, engine: "Java EL", pattern: /class java/ },
    { payload: "{{constructor.constructor('return 7*7')()}}", expected: "49", engine: "AngularJS sandbox" },

    // Unique markers to confirm execution
    { payload: "{{33333*3}}", expected: "99999", engine: "Generic multiplication" },
    { payload: "${44444*2}", expected: "88888", engine: "Generic EL multiplication" },
    { payload: "#{55555+1}", expected: "55556", engine: "Ruby/EL addition" },
  ];

  // Engine-specific confirmation payloads (used after detection)
  const ENGINE_CONFIRM = {
    "Jinja2": [
      { payload: "{{7*7}}", expected: "49" },
      { payload: "{{7*'7'}}", expected: "7777777" },
      { payload: "{{''.__class__}}", pattern: /class 'str'/ },
    ],
    "Twig": [
      { payload: "{{7*7}}", expected: "49" },
      { payload: "{{'/etc/passwd'|file_excerpt(1,30)}}", pattern: /root/ },
    ],
    "FreeMarker": [
      { payload: "${7*7}", expected: "49" },
      { payload: "${3+3}", expected: "6" },
    ],
    "Smarty": [
      { payload: "{7*7}", expected: "49" },
      { payload: "{math equation='7*7'}", expected: "49" },
    ],
    "ERB": [
      { payload: "<%= 7*7 %>", expected: "49" },
      { payload: "<%= 3+3 %>", expected: "6" },
    ],
    "Velocity": [
      { payload: "#set($x=7*7)${x}", expected: "49" },
    ],
  };

  // Error patterns that indicate template context
  const ERROR_PATTERNS = [
    /TemplateSyntaxError/i,
    /TemplateError/i,
    /UndefinedError/i,
    /Jinja2/i,
    /twig/i,
    /Smarty/i,
    /freemarker/i,
    /velocity/i,
    /thymeleaf/i,
    /ERB/i,
    /template.*error/i,
    /render.*error/i,
    /parse.*error.*template/i,
    /unexpected.*token.*\{/i,
  ];

  /**
   * Test a parameter for SSTI.
   */
  async function testParameter(baseUrl, paramName, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      parameter: paramName,
      url: baseUrl,
      vulnerable: false,
      engine: null,
      findings: [],
      tests: [],
    };

    // Get baseline
    const baseResp = await fetchBody(baseUrl);
    if (!baseResp || _aborted) { _running = false; return results; }

    // Run detection payloads
    for (const entry of DETECTION_PAYLOADS) {
      if (_aborted) break;

      const url = new URL(baseUrl);
      url.searchParams.set(paramName, entry.payload);
      const body = await fetchBody(url.toString());
      if (!body) continue;

      const test = {
        payload: entry.payload,
        engine: entry.engine,
        expected: entry.expected,
        found: false,
      };

      // Check for evaluated expression in response
      if (entry.expected && body.includes(entry.expected) && !baseResp.includes(entry.expected)) {
        // Confirm it's not just the payload being reflected as text
        if (!body.includes(entry.payload)) {
          test.found = true;
          results.vulnerable = true;
          results.engine = entry.engine;
          results.findings.push({
            severity: "critical",
            category: "Server-Side Template Injection (SSTI)",
            title: `SSTI confirmed in parameter: ${paramName}`,
            description: `Template expression was evaluated server-side. Engine: ${entry.engine}`,
            url: baseUrl,
            evidence: `Payload: ${entry.payload}\nExpected output: ${entry.expected}\nFound in response: YES\nEngine: ${entry.engine}`,
            module: "injection-ssti",
          });
          results.tests.push(test);
          break;
        }
      }

      // Check pattern-based detection
      if (entry.pattern && entry.pattern.test(body) && !entry.pattern.test(baseResp)) {
        test.found = true;
        results.vulnerable = true;
        results.engine = entry.engine;
        results.findings.push({
          severity: "critical",
          category: "Server-Side Template Injection (SSTI)",
          title: `SSTI detected via pattern in parameter: ${paramName}`,
          description: `Template engine internal data exposed. Engine: ${entry.engine}`,
          url: baseUrl,
          evidence: `Payload: ${entry.payload}\nPattern matched: ${entry.pattern}\nEngine: ${entry.engine}`,
          module: "injection-ssti",
        });
        results.tests.push(test);
        break;
      }

      // Check for template errors
      for (const errPattern of ERROR_PATTERNS) {
        if (errPattern.test(body) && !errPattern.test(baseResp)) {
          test.errorTriggered = true;
          results.findings.push({
            severity: "high",
            category: "Server-Side Template Injection (SSTI)",
            title: `Template error triggered in parameter: ${paramName}`,
            description: `Template engine error message detected, suggesting input reaches a template context.`,
            url: baseUrl,
            evidence: `Payload: ${entry.payload}\nError pattern: ${errPattern}`,
            module: "injection-ssti",
          });
          results.vulnerable = true;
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

  return { testParameter, isRunning, abort, DETECTION_PAYLOADS, ENGINE_CONFIRM };
})();
