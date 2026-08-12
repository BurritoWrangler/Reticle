/**
 * Reticle - Repeater Module
 * Allows operator to take any captured request, modify it, and resend.
 * Supports full control over method, URL, headers, and body.
 */

const Repeater = (() => {
  let _history = []; // History of repeated requests with responses
  let _maxHistory = 200;

  /**
   * Repeater request structure:
   * {
   *   id: number,
   *   name: string,          // Optional label
   *   request: {
   *     method: string,
   *     url: string,
   *     headers: [{name, value}],
   *     body: string | null,
   *   },
   *   response: {
   *     statusCode: number,
   *     statusText: string,
   *     headers: [{name, value}],
   *     body: string,
   *     duration: number,
   *     size: number,
   *   } | null,
   *   timestamp: number,
   *   error: string | null,
   * }
   */

  let _idCounter = 0;

  /**
   * Send a custom request and capture the full response.
   * @param {object} reqConfig - { method, url, headers: [{name, value}], body }
   * @param {object} options - { followRedirects, timeout, name }
   * @returns {object} Full request/response pair
   */
  async function send(reqConfig, options = {}) {
    const entry = {
      id: ++_idCounter,
      name: options.name || "",
      request: {
        method: (reqConfig.method || "GET").toUpperCase(),
        url: reqConfig.url,
        headers: reqConfig.headers || [],
        body: reqConfig.body || null,
      },
      response: null,
      timestamp: Date.now(),
      error: null,
    };

    try {
      // Build fetch options
      const fetchOptions = {
        method: entry.request.method,
        redirect: options.followRedirects === false ? "manual" : "follow",
        credentials: "include",
      };

      // Set headers
      const headers = new Headers();
      entry.request.headers.forEach((h) => {
        if (h.name && h.value) {
          headers.set(h.name, h.value);
        }
      });
      fetchOptions.headers = headers;

      // Set body for methods that support it
      if (entry.request.body && !["GET", "HEAD"].includes(entry.request.method)) {
        fetchOptions.body = entry.request.body;
      }

      // Timeout handling
      const timeout = options.timeout || 30000;
      const controller = new AbortController();
      fetchOptions.signal = controller.signal;
      const timer = setTimeout(() => controller.abort(), timeout);

      const startTime = performance.now();
      const response = await fetch(entry.request.url, fetchOptions);
      const endTime = performance.now();
      clearTimeout(timer);

      // Read response body
      const responseBody = await response.text();

      // Extract response headers
      const responseHeaders = [];
      response.headers.forEach((value, name) => {
        responseHeaders.push({ name, value });
      });

      entry.response = {
        statusCode: response.status,
        statusText: response.statusText,
        headers: responseHeaders,
        body: responseBody,
        duration: Math.round(endTime - startTime),
        size: responseBody.length,
      };
    } catch (err) {
      if (err.name === "AbortError") {
        entry.error = "Request timed out";
      } else {
        entry.error = err.message || "Network error";
      }
    }

    _history.push(entry);
    if (_history.length > _maxHistory) {
      _history = _history.slice(-_maxHistory);
    }

    return entry;
  }

  /**
   * Build a repeater request config from a logger entry.
   */
  function fromLoggerEntry(logEntry) {
    return {
      method: logEntry.method,
      url: logEntry.url,
      headers: logEntry.requestHeaders || [],
      body: logEntry.requestBody || null,
    };
  }

  /**
   * Clone and modify a request config.
   * @param {object} reqConfig - Original request
   * @param {object} modifications - { method?, url?, headers?, body?, paramOverrides? }
   */
  function modify(reqConfig, modifications) {
    const modified = {
      method: modifications.method || reqConfig.method,
      url: modifications.url || reqConfig.url,
      headers: modifications.headers || [...reqConfig.headers],
      body: modifications.body !== undefined ? modifications.body : reqConfig.body,
    };

    // Apply parameter overrides to URL
    if (modifications.paramOverrides) {
      const url = new URL(modified.url);
      Object.entries(modifications.paramOverrides).forEach(([key, value]) => {
        if (value === null) {
          url.searchParams.delete(key);
        } else {
          url.searchParams.set(key, value);
        }
      });
      modified.url = url.toString();
    }

    // Apply header overrides
    if (modifications.headerOverrides) {
      Object.entries(modifications.headerOverrides).forEach(([name, value]) => {
        const idx = modified.headers.findIndex(
          (h) => h.name.toLowerCase() === name.toLowerCase()
        );
        if (value === null) {
          if (idx >= 0) modified.headers.splice(idx, 1);
        } else if (idx >= 0) {
          modified.headers[idx].value = value;
        } else {
          modified.headers.push({ name, value });
        }
      });
    }

    return modified;
  }

  /**
   * Send the same request multiple times for comparison.
   * Useful for detecting non-deterministic behavior.
   */
  async function sendMultiple(reqConfig, count = 3, delayMs = 200) {
    const results = [];
    for (let i = 0; i < count; i++) {
      const result = await send(reqConfig, { name: `Repeat #${i + 1}` });
      results.push(result);
      if (i < count - 1 && delayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
    return results;
  }

  /**
   * Compare two responses for differences.
   */
  function compareResponses(resp1, resp2) {
    if (!resp1 || !resp2) return { comparable: false };

    return {
      comparable: true,
      statusMatch: resp1.statusCode === resp2.statusCode,
      sizeMatch: resp1.size === resp2.size,
      sizeDiff: Math.abs(resp1.size - resp2.size),
      durationDiff: Math.abs(resp1.duration - resp2.duration),
      bodyMatch: resp1.body === resp2.body,
      headerDiffs: findHeaderDiffs(resp1.headers, resp2.headers),
    };
  }

  function findHeaderDiffs(headers1, headers2) {
    const diffs = [];
    const map1 = new Map(headers1.map((h) => [h.name.toLowerCase(), h.value]));
    const map2 = new Map(headers2.map((h) => [h.name.toLowerCase(), h.value]));

    map1.forEach((value, name) => {
      if (!map2.has(name)) {
        diffs.push({ name, type: "removed", value1: value, value2: null });
      } else if (map2.get(name) !== value) {
        diffs.push({ name, type: "changed", value1: value, value2: map2.get(name) });
      }
    });

    map2.forEach((value, name) => {
      if (!map1.has(name)) {
        diffs.push({ name, type: "added", value1: null, value2: value });
      }
    });

    return diffs;
  }

  function getHistory() {
    return [..._history];
  }

  function getHistoryEntry(id) {
    return _history.find((e) => e.id === id) || null;
  }

  function clearHistory() {
    _history = [];
  }

  return {
    send,
    fromLoggerEntry,
    modify,
    sendMultiple,
    compareResponses,
    getHistory,
    getHistoryEntry,
    clearHistory,
  };
})();
