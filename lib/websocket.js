/**
 * Reticle - WebSocket Inspector Module
 * Intercepts, logs, and replays WebSocket frames.
 * Hooks into WebSocket constructor via content script injection.
 */

const WebSocketInspector = (() => {
  let _connections = []; // All tracked WebSocket connections
  let _frames = [];      // All captured frames
  let _enabled = false;
  let _maxFrames = 2000;
  let _idCounter = 0;

  /**
   * Connection structure:
   * {
   *   id: number,
   *   url: string,
   *   protocols: string[],
   *   status: "connecting" | "open" | "closed" | "error",
   *   openedAt: number,
   *   closedAt: number | null,
   *   closeCode: number | null,
   *   closeReason: string | null,
   *   tabId: number,
   *   frameCount: { sent: number, received: number },
   * }
   *
   * Frame structure:
   * {
   *   id: number,
   *   connectionId: number,
   *   direction: "sent" | "received",
   *   data: string,
   *   dataType: "text" | "binary",
   *   size: number,
   *   timestamp: number,
   * }
   */

  function setEnabled(enabled) {
    _enabled = enabled;
  }

  function isEnabled() {
    return _enabled;
  }

  /**
   * Register a new WebSocket connection (called from content script).
   */
  function registerConnection(data) {
    if (!_enabled) return null;

    const conn = {
      id: ++_idCounter,
      url: data.url,
      protocols: data.protocols || [],
      status: "connecting",
      openedAt: Date.now(),
      closedAt: null,
      closeCode: null,
      closeReason: null,
      tabId: data.tabId || 0,
      frameCount: { sent: 0, received: 0 },
    };

    _connections.push(conn);
    return conn.id;
  }

  /**
   * Update connection status.
   */
  function updateConnection(connId, update) {
    const conn = _connections.find((c) => c.id === connId);
    if (!conn) return;

    if (update.status) conn.status = update.status;
    if (update.closedAt) conn.closedAt = update.closedAt;
    if (update.closeCode !== undefined) conn.closeCode = update.closeCode;
    if (update.closeReason !== undefined) conn.closeReason = update.closeReason;
  }

  /**
   * Log a WebSocket frame.
   */
  function logFrame(data) {
    if (!_enabled) return;

    const frame = {
      id: ++_idCounter,
      connectionId: data.connectionId,
      direction: data.direction, // "sent" or "received"
      data: data.data,
      dataType: data.dataType || "text",
      size: data.data ? data.data.length : 0,
      timestamp: Date.now(),
    };

    _frames.push(frame);

    // Update connection frame count
    const conn = _connections.find((c) => c.id === data.connectionId);
    if (conn) {
      if (data.direction === "sent") conn.frameCount.sent++;
      else conn.frameCount.received++;
    }

    // Trim if needed
    if (_frames.length > _maxFrames) {
      _frames = _frames.slice(-_maxFrames);
    }

    return frame;
  }

  /**
   * Get all connections.
   */
  function getConnections(filter = {}) {
    let results = [..._connections];
    if (filter.status) results = results.filter((c) => c.status === filter.status);
    if (filter.url) results = results.filter((c) => c.url.includes(filter.url));
    return results;
  }

  /**
   * Get frames for a specific connection.
   */
  function getFrames(connectionId = null, filter = {}) {
    let results = connectionId
      ? _frames.filter((f) => f.connectionId === connectionId)
      : [..._frames];

    if (filter.direction) results = results.filter((f) => f.direction === filter.direction);
    if (filter.contains) {
      const search = filter.contains.toLowerCase();
      results = results.filter((f) => f.data && f.data.toLowerCase().includes(search));
    }
    if (filter.limit) results = results.slice(-filter.limit);

    return results;
  }

  /**
   * Replay a captured frame by sending it on an active connection.
   * This is done via the content script.
   */
  function buildReplayPayload(frameId, modifications = {}) {
    const frame = _frames.find((f) => f.id === frameId);
    if (!frame) return null;

    return {
      connectionId: modifications.connectionId || frame.connectionId,
      data: modifications.data || frame.data,
      originalFrame: frame,
    };
  }

  /**
   * Build a fuzz payload set for WebSocket testing.
   */
  function generateFuzzPayloads(originalData) {
    const payloads = [];

    // Try to parse as JSON and fuzz fields
    try {
      const json = JSON.parse(originalData);
      payloads.push(...fuzzJSON(json));
    } catch (e) {
      // Not JSON, fuzz as plain text
      payloads.push(...fuzzText(originalData));
    }

    return payloads;
  }

  function fuzzJSON(obj) {
    const payloads = [];
    const original = JSON.stringify(obj);

    // Inject into string values
    const fuzzStrings = [
      '<script>alert(1)</script>',
      "' OR '1'='1",
      "../../../etc/passwd",
      "{{7*7}}",
      "${7*7}",
      Array(1000).fill("A").join(""),
    ];

    function fuzzObject(o, path = "") {
      if (typeof o === "object" && o !== null) {
        for (const [key, value] of Object.entries(o)) {
          if (typeof value === "string") {
            fuzzStrings.forEach((fuzz) => {
              const modified = JSON.parse(original);
              setNestedValue(modified, path ? `${path}.${key}` : key, fuzz);
              payloads.push({
                data: JSON.stringify(modified),
                description: `Fuzzed ${path ? path + "." : ""}${key} with: ${fuzz.substring(0, 30)}`,
              });
            });
          } else if (typeof value === "number") {
            [-1, 0, 99999999, 0.1, NaN].forEach((fuzz) => {
              const modified = JSON.parse(original);
              setNestedValue(modified, path ? `${path}.${key}` : key, fuzz);
              payloads.push({
                data: JSON.stringify(modified),
                description: `Fuzzed ${path ? path + "." : ""}${key} with: ${fuzz}`,
              });
            });
          } else if (typeof value === "object") {
            fuzzObject(value, path ? `${path}.${key}` : key);
          }
        }
      }
    }

    fuzzObject(obj);
    return payloads;
  }

  function fuzzText(text) {
    const payloads = [];
    const fuzzValues = [
      '<script>alert(1)</script>',
      "' OR '1'='1",
      Array(1000).fill("A").join(""),
      "\x00\x01\x02\x03",
      "../../../../etc/passwd",
    ];

    fuzzValues.forEach((fuzz) => {
      payloads.push({
        data: fuzz,
        description: `Replaced with: ${fuzz.substring(0, 30)}`,
      });
      payloads.push({
        data: text + fuzz,
        description: `Appended: ${fuzz.substring(0, 30)}`,
      });
    });

    return payloads;
  }

  function setNestedValue(obj, path, value) {
    const keys = path.split(".");
    let current = obj;
    for (let i = 0; i < keys.length - 1; i++) {
      current = current[keys[i]];
      if (!current) return;
    }
    current[keys[keys.length - 1]] = value;
  }

  /**
   * Analyze WebSocket traffic for security issues.
   */
  function analyzeTraffic(connectionId = null) {
    const frames = getFrames(connectionId);
    const findings = [];

    // Check for unencrypted WebSocket (ws:// instead of wss://)
    const conn = connectionId ? _connections.find((c) => c.id === connectionId) : null;
    if (conn && conn.url.startsWith("ws://")) {
      findings.push({
        severity: "high",
        title: "Unencrypted WebSocket connection",
        description: `WebSocket connection to ${conn.url} uses ws:// (unencrypted)`,
      });
    }

    // Check for sensitive data in frames
    const sensitivePatterns = [
      { pattern: /password/i, label: "password" },
      { pattern: /token/i, label: "token" },
      { pattern: /api[_-]?key/i, label: "API key" },
      { pattern: /secret/i, label: "secret" },
      { pattern: /credit.?card/i, label: "credit card" },
      { pattern: /\b\d{16}\b/, label: "possible card number" },
    ];

    frames.forEach((frame) => {
      if (!frame.data) return;
      sensitivePatterns.forEach(({ pattern, label }) => {
        if (pattern.test(frame.data)) {
          findings.push({
            severity: "medium",
            title: `Sensitive data in WebSocket frame: ${label}`,
            description: `Frame ${frame.id} (${frame.direction}) appears to contain ${label}`,
            evidence: frame.data.substring(0, 200),
          });
        }
      });
    });

    // Check for lack of authentication in initial messages
    const sentFrames = frames.filter((f) => f.direction === "sent");
    if (sentFrames.length > 0) {
      const firstSent = sentFrames[0];
      try {
        const parsed = JSON.parse(firstSent.data);
        if (!parsed.token && !parsed.auth && !parsed.session && !parsed.authorization) {
          findings.push({
            severity: "info",
            title: "No authentication token in initial WebSocket message",
            description: "First sent message does not appear to contain authentication data",
          });
        }
      } catch (e) {}
    }

    return findings;
  }

  function clear() {
    _connections = [];
    _frames = [];
  }

  function getStats() {
    return {
      connections: _connections.length,
      activeConnections: _connections.filter((c) => c.status === "open").length,
      totalFrames: _frames.length,
      sentFrames: _frames.filter((f) => f.direction === "sent").length,
      receivedFrames: _frames.filter((f) => f.direction === "received").length,
    };
  }

  return {
    setEnabled,
    isEnabled,
    registerConnection,
    updateConnection,
    logFrame,
    getConnections,
    getFrames,
    buildReplayPayload,
    generateFuzzPayloads,
    analyzeTraffic,
    clear,
    getStats,
  };
})();
