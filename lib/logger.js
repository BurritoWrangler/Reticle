/**
 * Reticle - Request/Response Logger
 * Captures all in-scope HTTP traffic with full headers and bodies.
 * Acts as a proxy-style history for inspection and feeding into other tools.
 */

const RequestLogger = (() => {
  let _enabled = true;
  let _entries = [];
  let _maxEntries = 5000;
  let _idCounter = 0;
  let _pendingRequests = new Map(); // requestId -> partial entry

  /**
   * Entry structure:
   * {
   *   id: number,
   *   method: string,
   *   url: string,
   *   requestHeaders: [{name, value}],
   *   requestBody: string | null,
   *   statusCode: number,
   *   statusLine: string,
   *   responseHeaders: [{name, value}],
   *   responseBody: string | null,
   *   contentType: string,
   *   contentLength: number,
   *   timestamp: number,
   *   duration: number,
   *   fromCache: boolean,
   *   ip: string | null,
   *   tabId: number,
   *   initiator: string | null,
   *   flags: string[],  // e.g., ["redirect", "error", "has-params"]
   * }
   */

  function setEnabled(enabled) {
    _enabled = enabled;
  }

  function isEnabled() {
    return _enabled;
  }

  function setMaxEntries(max) {
    _maxEntries = max;
    trimEntries();
  }

  function trimEntries() {
    if (_entries.length > _maxEntries) {
      _entries = _entries.slice(-_maxEntries);
    }
  }

  function clear() {
    _entries = [];
    _pendingRequests.clear();
  }

  function getEntries(filter = {}) {
    let results = [..._entries];

    if (filter.method) {
      results = results.filter((e) => e.method === filter.method.toUpperCase());
    }
    if (filter.urlContains) {
      const search = filter.urlContains.toLowerCase();
      results = results.filter((e) => e.url.toLowerCase().includes(search));
    }
    if (filter.statusCode) {
      results = results.filter((e) => e.statusCode === filter.statusCode);
    }
    if (filter.statusRange) {
      const [min, max] = filter.statusRange;
      results = results.filter((e) => e.statusCode >= min && e.statusCode <= max);
    }
    if (filter.contentType) {
      results = results.filter(
        (e) => e.contentType && e.contentType.includes(filter.contentType)
      );
    }
    if (filter.hasParams) {
      results = results.filter((e) => e.url.includes("?"));
    }
    if (filter.minSize) {
      results = results.filter((e) => e.contentLength >= filter.minSize);
    }
    if (filter.limit) {
      results = results.slice(-filter.limit);
    }

    return results;
  }

  function getEntry(id) {
    return _entries.find((e) => e.id === id) || null;
  }

  function getStats() {
    return {
      totalRequests: _entries.length,
      methods: countBy(_entries, "method"),
      statusCodes: countByRange(_entries),
      contentTypes: countContentTypes(_entries),
      totalSize: _entries.reduce((sum, e) => sum + (e.contentLength || 0), 0),
    };
  }

  function countBy(arr, key) {
    const counts = {};
    arr.forEach((item) => {
      const val = item[key] || "unknown";
      counts[val] = (counts[val] || 0) + 1;
    });
    return counts;
  }

  function countByRange(arr) {
    const ranges = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, other: 0 };
    arr.forEach((item) => {
      const code = item.statusCode;
      if (code >= 200 && code < 300) ranges["2xx"]++;
      else if (code >= 300 && code < 400) ranges["3xx"]++;
      else if (code >= 400 && code < 500) ranges["4xx"]++;
      else if (code >= 500 && code < 600) ranges["5xx"]++;
      else ranges.other++;
    });
    return ranges;
  }

  function countContentTypes(arr) {
    const counts = {};
    arr.forEach((item) => {
      const ct = (item.contentType || "unknown").split(";")[0].trim();
      counts[ct] = (counts[ct] || 0) + 1;
    });
    return counts;
  }

  // ── webRequest Lifecycle Hooks ──

  /**
   * Called on onBeforeRequest - captures request body
   */
  function onBeforeRequest(details) {
    if (!_enabled) return;

    const entry = {
      id: ++_idCounter,
      method: details.method,
      url: details.url,
      requestHeaders: [],
      requestBody: null,
      statusCode: 0,
      statusLine: "",
      responseHeaders: [],
      responseBody: null,
      contentType: "",
      contentLength: 0,
      timestamp: Date.now(),
      duration: 0,
      fromCache: false,
      ip: null,
      tabId: details.tabId,
      initiator: details.originUrl || null,
      flags: [],
    };

    // Capture request body if present
    if (details.requestBody) {
      if (details.requestBody.formData) {
        entry.requestBody = formatFormData(details.requestBody.formData);
        entry.flags.push("form-data");
      } else if (details.requestBody.raw) {
        entry.requestBody = decodeRawBody(details.requestBody.raw);
        entry.flags.push("raw-body");
      }
    }

    if (entry.url.includes("?")) {
      entry.flags.push("has-params");
    }

    _pendingRequests.set(details.requestId, entry);
  }

  /**
   * Called on onSendHeaders - captures request headers
   */
  function onSendHeaders(details) {
    if (!_enabled) return;

    const entry = _pendingRequests.get(details.requestId);
    if (entry) {
      entry.requestHeaders = details.requestHeaders || [];
    }
  }

  /**
   * Called on onCompleted - captures response headers and finalizes entry
   */
  function onCompleted(details) {
    if (!_enabled) return;

    const entry = _pendingRequests.get(details.requestId);
    if (!entry) return;

    entry.statusCode = details.statusCode;
    entry.statusLine = `${details.statusCode} ${details.statusLine || ""}`.trim();
    entry.responseHeaders = details.responseHeaders || [];
    entry.fromCache = details.fromCache || false;
    entry.ip = details.ip || null;
    entry.duration = Date.now() - entry.timestamp;

    // Extract content type and length from response headers
    entry.responseHeaders.forEach((h) => {
      const name = h.name.toLowerCase();
      if (name === "content-type") entry.contentType = h.value;
      if (name === "content-length") entry.contentLength = parseInt(h.value, 10) || 0;
    });

    if (details.statusCode >= 300 && details.statusCode < 400) {
      entry.flags.push("redirect");
    }

    _entries.push(entry);
    _pendingRequests.delete(details.requestId);
    trimEntries();
  }

  /**
   * Called on onErrorOccurred - marks failed requests
   */
  function onError(details) {
    if (!_enabled) return;

    const entry = _pendingRequests.get(details.requestId);
    if (!entry) return;

    entry.statusCode = 0;
    entry.statusLine = details.error || "Network Error";
    entry.duration = Date.now() - entry.timestamp;
    entry.flags.push("error");

    _entries.push(entry);
    _pendingRequests.delete(details.requestId);
    trimEntries();
  }

  // ── Helpers ──

  function formatFormData(formData) {
    const parts = [];
    for (const [key, values] of Object.entries(formData)) {
      values.forEach((val) => {
        parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(val)}`);
      });
    }
    return parts.join("&");
  }

  function decodeRawBody(rawParts) {
    try {
      const decoder = new TextDecoder("utf-8");
      return rawParts
        .map((part) => {
          if (part.bytes) {
            return decoder.decode(new Uint8Array(part.bytes));
          }
          return "[binary data]";
        })
        .join("");
    } catch (e) {
      return "[unable to decode body]";
    }
  }

  /**
   * Export entries for external use
   */
  function exportHAR() {
    return {
      log: {
        version: "1.2",
        creator: { name: "Reticle", version: "1.0.0" },
        entries: _entries.map((e) => ({
          startedDateTime: new Date(e.timestamp).toISOString(),
          time: e.duration,
          request: {
            method: e.method,
            url: e.url,
            headers: e.requestHeaders,
            postData: e.requestBody ? { text: e.requestBody } : undefined,
          },
          response: {
            status: e.statusCode,
            statusText: e.statusLine,
            headers: e.responseHeaders,
            content: { size: e.contentLength, mimeType: e.contentType },
          },
          timings: { send: 0, wait: e.duration, receive: 0 },
        })),
      },
    };
  }

  return {
    setEnabled,
    isEnabled,
    setMaxEntries,
    clear,
    getEntries,
    getEntry,
    getStats,
    onBeforeRequest,
    onSendHeaders,
    onCompleted,
    onError,
    exportHAR,
  };
})();
