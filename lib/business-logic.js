/**
 * Reticle - Business Logic Fuzzer
 * Replays request sequences with modified parameters to find logic flaws.
 * Tests negative amounts, out-of-order steps, skipped stages, and boundary values.
 */

const BusinessLogicFuzzer = (() => {
  let _running = false;
  let _aborted = false;

  // Value manipulation strategies
  const VALUE_MUTATIONS = {
    numeric: [
      { name: "Negative", transform: (v) => "-" + v },
      { name: "Zero", transform: () => "0" },
      { name: "Very large", transform: () => "99999999" },
      { name: "Decimal", transform: (v) => v + ".99" },
      { name: "Scientific", transform: (v) => v + "e2" },
      { name: "Max int", transform: () => "2147483647" },
      { name: "Overflow", transform: () => "2147483648" },
      { name: "Negative max", transform: () => "-2147483648" },
      { name: "Float precision", transform: () => "0.0000001" },
    ],
    quantity: [
      { name: "Negative quantity", transform: () => "-1" },
      { name: "Zero quantity", transform: () => "0" },
      { name: "Fractional quantity", transform: () => "0.5" },
      { name: "Very large quantity", transform: () => "999999" },
    ],
    price: [
      { name: "Negative price", transform: () => "-100" },
      { name: "Zero price", transform: () => "0" },
      { name: "One cent", transform: () => "0.01" },
      { name: "Price overflow", transform: () => "99999999.99" },
    ],
    status: [
      { name: "Skip to complete", transform: () => "complete" },
      { name: "Reset to start", transform: () => "pending" },
      { name: "Admin status", transform: () => "admin" },
      { name: "Invalid status", transform: () => "undefined" },
    ],
    role: [
      { name: "Admin role", transform: () => "admin" },
      { name: "Root role", transform: () => "root" },
      { name: "Superuser", transform: () => "superuser" },
      { name: "Numeric 1", transform: () => "1" },
      { name: "Numeric 0", transform: () => "0" },
    ],
  };

  // Parameter name heuristics for choosing mutation strategy
  const PARAM_HEURISTICS = {
    numeric: [/amount/i, /total/i, /price/i, /cost/i, /quantity/i, /qty/i, /count/i, /num/i, /balance/i, /credit/i, /points/i, /discount/i],
    quantity: [/quantity/i, /qty/i, /count/i, /items/i, /units/i],
    price: [/price/i, /amount/i, /cost/i, /total/i, /payment/i, /charge/i, /fee/i],
    status: [/status/i, /state/i, /step/i, /stage/i, /phase/i, /progress/i],
    role: [/role/i, /type/i, /level/i, /access/i, /permission/i, /admin/i, /privilege/i],
  };

  /**
   * Fuzz a single request by mutating its parameters.
   * @param {object} request - { method, url, headers, body }
   * @param {object} options - { targetParams, strategies }
   */
  async function fuzzRequest(request, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      originalRequest: request,
      mutations: [],
      anomalies: [],
      findings: [],
    };

    // Get baseline response
    const baseline = await sendRequest(request);
    if (!baseline) { _running = false; return results; }

    // Identify parameters to mutate
    const params = extractParams(request);
    const targetParams = options.targetParams || params.map((p) => p.name);

    for (const param of params) {
      if (_aborted) break;
      if (!targetParams.includes(param.name)) continue;

      // Choose mutation strategy based on parameter name
      const strategies = options.strategies || chooseStrategies(param.name, param.value);

      for (const strategy of strategies) {
        if (_aborted) break;

        const mutatedValue = strategy.transform(param.value);
        const mutatedRequest = applyMutation(request, param, mutatedValue);
        const response = await sendRequest(mutatedRequest);

        if (!response) continue;

        const mutation = {
          parameter: param.name,
          original: param.value,
          mutated: mutatedValue,
          strategy: strategy.name,
          statusCode: response.status,
          sizeDiff: response.body.length - baseline.body.length,
          anomaly: false,
        };

        // Detect anomalies
        const anomalies = detectAnomalies(baseline, response, strategy.name);
        if (anomalies.length > 0) {
          mutation.anomaly = true;
          mutation.anomalyDetails = anomalies;
          results.anomalies.push({
            parameter: param.name,
            strategy: strategy.name,
            mutatedValue,
            anomalies,
          });

          // Generate findings for significant anomalies
          for (const anomaly of anomalies) {
            if (anomaly.severity === "high" || anomaly.severity === "critical") {
              results.findings.push({
                severity: anomaly.severity,
                category: "Business Logic Flaw",
                title: `${anomaly.type}: ${param.name} (${strategy.name})`,
                description: anomaly.description,
                url: request.url,
                evidence: `Parameter: ${param.name}\nOriginal: ${param.value}\nMutated: ${mutatedValue}\nStrategy: ${strategy.name}\n${anomaly.evidence}`,
                module: "business-logic",
              });
            }
          }
        }

        results.mutations.push(mutation);
        await sleep(200);
      }
    }

    _running = false;
    return results;
  }

  /**
   * Test a multi-step workflow by replaying requests out of order or skipping steps.
   * @param {array} steps - Array of request objects representing the workflow
   */
  async function fuzzWorkflow(steps, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      steps: steps.length,
      tests: [],
      findings: [],
    };

    // Test: Skip intermediate steps (go directly to final step)
    if (steps.length > 2) {
      const finalStep = steps[steps.length - 1];
      const resp = await sendRequest(finalStep);
      if (resp && resp.status >= 200 && resp.status < 400) {
        const test = { name: "Skip to final step", statusCode: resp.status, size: resp.body.length };
        results.tests.push(test);

        if (!/error|invalid|unauthorized|denied/i.test(resp.body.substring(0, 500))) {
          results.findings.push({
            severity: "high",
            category: "Business Logic Flaw",
            title: "Workflow step skipping possible",
            description: "The final step of a multi-step process can be accessed directly without completing prior steps.",
            url: finalStep.url,
            evidence: `Directly accessed step ${steps.length} of ${steps.length}\nStatus: ${resp.status}`,
            module: "business-logic",
          });
        }
      }
    }

    // Test: Replay earlier step after completion
    if (steps.length > 1 && !_aborted) {
      // Execute all steps normally first
      for (const step of steps) {
        if (_aborted) break;
        await sendRequest(step);
        await sleep(300);
      }

      // Then try replaying step 1
      const replayResp = await sendRequest(steps[0]);
      if (replayResp && replayResp.status >= 200 && replayResp.status < 400) {
        results.tests.push({ name: "Replay first step", statusCode: replayResp.status });
        if (!/already|completed|duplicate/i.test(replayResp.body)) {
          results.findings.push({
            severity: "medium",
            category: "Business Logic Flaw",
            title: "Workflow replay possible",
            description: "A completed workflow step can be replayed, potentially allowing duplicate actions.",
            url: steps[0].url,
            evidence: `Replayed step 1 after completing all ${steps.length} steps\nStatus: ${replayResp.status}`,
            module: "business-logic",
          });
        }
      }
    }

    // Test: Reverse order
    if (steps.length > 2 && !_aborted) {
      const reversed = [...steps].reverse();
      let anySucceeded = false;
      for (const step of reversed) {
        if (_aborted) break;
        const resp = await sendRequest(step);
        if (resp && resp.status >= 200 && resp.status < 400) anySucceeded = true;
        await sleep(200);
      }
      results.tests.push({ name: "Reversed order", anySucceeded });
    }

    _running = false;
    return results;
  }

  function extractParams(request) {
    const params = [];

    // URL parameters
    try {
      const url = new URL(request.url);
      url.searchParams.forEach((value, name) => {
        params.push({ name, value, location: "url" });
      });
    } catch (e) {}

    // Body parameters (URL-encoded)
    if (request.body && typeof request.body === "string") {
      if (request.body.includes("=")) {
        const bodyParams = new URLSearchParams(request.body);
        bodyParams.forEach((value, name) => {
          params.push({ name, value, location: "body" });
        });
      }
      // JSON body
      try {
        const json = JSON.parse(request.body);
        if (typeof json === "object") {
          for (const [name, value] of Object.entries(json)) {
            params.push({ name, value: String(value), location: "json-body" });
          }
        }
      } catch (e) {}
    }

    return params;
  }

  function chooseStrategies(paramName, value) {
    for (const [type, patterns] of Object.entries(PARAM_HEURISTICS)) {
      if (patterns.some((p) => p.test(paramName))) {
        return VALUE_MUTATIONS[type] || VALUE_MUTATIONS.numeric;
      }
    }
    // Default: if value is numeric, use numeric mutations
    if (/^\d+(\.\d+)?$/.test(value)) {
      return VALUE_MUTATIONS.numeric;
    }
    return VALUE_MUTATIONS.numeric.slice(0, 4); // Basic mutations for unknown params
  }

  function applyMutation(request, param, newValue) {
    const mutated = { ...request };

    if (param.location === "url") {
      const url = new URL(request.url);
      url.searchParams.set(param.name, newValue);
      mutated.url = url.toString();
    } else if (param.location === "body") {
      const bodyParams = new URLSearchParams(request.body);
      bodyParams.set(param.name, newValue);
      mutated.body = bodyParams.toString();
    } else if (param.location === "json-body") {
      const json = JSON.parse(request.body);
      json[param.name] = isNaN(newValue) ? newValue : Number(newValue);
      mutated.body = JSON.stringify(json);
    }

    return mutated;
  }

  function detectAnomalies(baseline, response, strategyName) {
    const anomalies = [];

    // Success where there should be failure (e.g., negative amount accepted)
    if (response.status >= 200 && response.status < 300 && baseline.status >= 200 && baseline.status < 300) {
      if (strategyName.includes("Negative") || strategyName.includes("Overflow")) {
        if (!/error|invalid|negative|cannot/i.test(response.body.substring(0, 500))) {
          anomalies.push({
            type: "Accepted invalid value",
            severity: "high",
            description: `Server accepted a ${strategyName.toLowerCase()} value without validation.`,
            evidence: `Strategy: ${strategyName}\nStatus: ${response.status} (accepted)`,
          });
        }
      }
    }

    // Status code change (error to success might indicate bypass)
    if (baseline.status >= 400 && response.status >= 200 && response.status < 300) {
      anomalies.push({
        type: "Access bypass",
        severity: "critical",
        description: `Mutation caused status to change from ${baseline.status} to ${response.status}.`,
        evidence: `Baseline status: ${baseline.status}\nMutated status: ${response.status}`,
      });
    }

    // Significant size increase (data leak)
    if (response.body.length > baseline.body.length * 3 && response.body.length > 1000) {
      anomalies.push({
        type: "Unexpected data returned",
        severity: "medium",
        description: `Response size increased dramatically (${baseline.body.length}B → ${response.body.length}B).`,
        evidence: `Size change: +${response.body.length - baseline.body.length}B`,
      });
    }

    return anomalies;
  }

  async function sendRequest(request) {
    try {
      const headers = new Headers();
      (request.headers || []).forEach((h) => headers.set(h.name, h.value));

      const opts = {
        method: request.method || "GET",
        headers,
        credentials: "include",
        signal: AbortSignal.timeout(10000),
      };
      if (request.body && opts.method !== "GET") opts.body = request.body;

      const resp = await fetch(request.url, opts);
      const body = await resp.text();
      return { status: resp.status, body };
    } catch (e) {
      return null;
    }
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  return { fuzzRequest, fuzzWorkflow, extractParams, isRunning, abort, VALUE_MUTATIONS };
})();
