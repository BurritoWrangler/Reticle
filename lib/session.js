/**
 * Reticle - Session Token Analysis Module
 * Collects session tokens over time, analyzes randomness and entropy,
 * detects predictable patterns and session fixation vulnerabilities.
 */

const SessionAnalyzer = (() => {
  let _tokens = []; // Collected token samples
  let _watching = false;
  let _watchConfig = null;

  /**
   * Token sample:
   * {
   *   value: string,
   *   source: "cookie" | "header" | "body" | "url",
   *   name: string,
   *   timestamp: number,
   *   url: string,
   * }
   */

  /**
   * Calculate Shannon entropy of a string.
   * Higher entropy = more random = better token.
   * Theoretical max for hex: 4.0 bits/char
   * Theoretical max for base64: 6.0 bits/char
   */
  function calculateEntropy(str) {
    if (!str || str.length === 0) return 0;

    const freq = {};
    for (const char of str) {
      freq[char] = (freq[char] || 0) + 1;
    }

    let entropy = 0;
    const len = str.length;
    for (const count of Object.values(freq)) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }

    return entropy;
  }

  /**
   * Calculate total entropy bits (entropy per char * length).
   */
  function totalEntropyBits(str) {
    return calculateEntropy(str) * str.length;
  }

  /**
   * Analyze character distribution of a token.
   */
  function analyzeCharset(str) {
    const charsets = {
      lowercase: /[a-z]/g,
      uppercase: /[A-Z]/g,
      digits: /[0-9]/g,
      hex: /[0-9a-fA-F]/g,
      special: /[^a-zA-Z0-9]/g,
      base64: /[a-zA-Z0-9+/=]/g,
    };

    const result = {};
    for (const [name, pattern] of Object.entries(charsets)) {
      const matches = str.match(pattern);
      result[name] = matches ? matches.length : 0;
    }

    // Determine likely encoding
    if (result.hex === str.length) {
      result.encoding = "hex";
    } else if (result.base64 === str.length) {
      result.encoding = "base64";
    } else {
      result.encoding = "mixed";
    }

    result.length = str.length;
    result.uniqueChars = new Set(str).size;

    return result;
  }

  /**
   * Detect sequential/predictable patterns across multiple tokens.
   */
  function detectPatterns(tokens) {
    if (tokens.length < 3) return { sufficient: false, patterns: [] };

    const patterns = [];
    const values = tokens.map((t) => t.value);

    // Check for incrementing numeric portions
    const numericParts = values.map((v) => {
      const nums = v.match(/\d+/g);
      return nums ? nums.map(Number) : [];
    });

    if (numericParts.every((p) => p.length > 0)) {
      // Check each numeric position for sequential increment
      const maxParts = Math.max(...numericParts.map((p) => p.length));
      for (let i = 0; i < maxParts; i++) {
        const partValues = numericParts.map((p) => p[i]).filter((v) => v !== undefined);
        if (partValues.length >= 3) {
          const diffs = [];
          for (let j = 1; j < partValues.length; j++) {
            diffs.push(partValues[j] - partValues[j - 1]);
          }
          const allSame = diffs.every((d) => d === diffs[0]);
          if (allSame && diffs[0] !== 0) {
            patterns.push({
              type: "sequential",
              severity: "critical",
              message: `Numeric portion at position ${i} increments by ${diffs[0]} each time`,
              evidence: partValues.slice(0, 5).join(" → "),
            });
          }
        }
      }
    }

    // Check for common prefixes (static portions)
    const commonPrefix = findCommonPrefix(values);
    if (commonPrefix.length > 0 && commonPrefix.length > values[0].length * 0.5) {
      patterns.push({
        type: "static_prefix",
        severity: "medium",
        message: `${Math.round((commonPrefix.length / values[0].length) * 100)}% of token is static`,
        evidence: `Common prefix: "${commonPrefix.substring(0, 30)}..."`,
      });
    }

    // Check for timestamp-based tokens
    const now = Date.now();
    for (const value of values) {
      // Check hex-encoded timestamps
      const hexNums = value.match(/[0-9a-f]{8,16}/gi) || [];
      for (const hexNum of hexNums) {
        const parsed = parseInt(hexNum, 16);
        // Check if it looks like a Unix timestamp (within last year)
        if (parsed > now / 1000 - 31536000 && parsed < now / 1000 + 86400) {
          patterns.push({
            type: "timestamp",
            severity: "high",
            message: "Token appears to contain a Unix timestamp",
            evidence: `Hex portion "${hexNum}" decodes to timestamp ${new Date(parsed * 1000).toISOString()}`,
          });
          break;
        }
        // Millisecond timestamp
        if (parsed > now - 31536000000 && parsed < now + 86400000) {
          patterns.push({
            type: "timestamp",
            severity: "high",
            message: "Token appears to contain a millisecond timestamp",
            evidence: `Portion decodes to ${new Date(parsed).toISOString()}`,
          });
          break;
        }
      }
    }

    // Check for low entropy
    const avgEntropy = values.reduce((sum, v) => sum + calculateEntropy(v), 0) / values.length;
    if (avgEntropy < 3.0) {
      patterns.push({
        type: "low_entropy",
        severity: "high",
        message: `Average entropy is ${avgEntropy.toFixed(2)} bits/char (recommended: ≥4.0 for hex, ≥5.0 for base64)`,
        evidence: `Tokens may be predictable`,
      });
    }

    // Check for duplicate tokens
    const uniqueValues = new Set(values);
    if (uniqueValues.size < values.length) {
      patterns.push({
        type: "duplicates",
        severity: "high",
        message: `${values.length - uniqueValues.size} duplicate tokens found out of ${values.length} samples`,
        evidence: "Session tokens should be unique",
      });
    }

    return { sufficient: true, patterns };
  }

  function findCommonPrefix(strings) {
    if (strings.length === 0) return "";
    let prefix = strings[0];
    for (let i = 1; i < strings.length; i++) {
      while (strings[i].indexOf(prefix) !== 0) {
        prefix = prefix.substring(0, prefix.length - 1);
        if (prefix === "") return "";
      }
    }
    return prefix;
  }

  /**
   * Add a token sample for analysis.
   */
  function addSample(token) {
    _tokens.push({
      value: token.value,
      source: token.source || "cookie",
      name: token.name || "session",
      timestamp: Date.now(),
      url: token.url || "",
    });
  }

  /**
   * Collect tokens from response cookies.
   * Called by background.js on each in-scope response.
   */
  function collectFromHeaders(responseHeaders, url, cookieNames = []) {
    if (!_watching) return;

    const targetNames = cookieNames.length > 0
      ? cookieNames
      : _watchConfig?.cookieNames || ["session", "PHPSESSID", "JSESSIONID", "ASP.NET_SessionId", "connect.sid", "token"];

    responseHeaders.forEach((header) => {
      if (header.name.toLowerCase() === "set-cookie") {
        const parts = header.value.split(";");
        const [nameValue] = parts;
        const eqIdx = nameValue.indexOf("=");
        if (eqIdx > 0) {
          const name = nameValue.substring(0, eqIdx).trim();
          const value = nameValue.substring(eqIdx + 1).trim();

          const isTarget = targetNames.some(
            (t) => name.toLowerCase().includes(t.toLowerCase())
          );

          if (isTarget && value) {
            addSample({ value, source: "cookie", name, url });
          }
        }
      }
    });
  }

  /**
   * Start watching for session tokens in traffic.
   */
  function startWatching(config = {}) {
    _watching = true;
    _watchConfig = {
      cookieNames: config.cookieNames || [],
      headerNames: config.headerNames || [],
      maxSamples: config.maxSamples || 100,
    };
  }

  function stopWatching() {
    _watching = false;
    _watchConfig = null;
  }

  function isWatching() {
    return _watching;
  }

  /**
   * Run full analysis on collected tokens.
   */
  function analyze(tokenName = null) {
    let tokens = _tokens;
    if (tokenName) {
      tokens = _tokens.filter((t) => t.name === tokenName);
    }

    if (tokens.length === 0) {
      return { error: "No tokens collected", samples: 0 };
    }

    const values = tokens.map((t) => t.value);
    const entropies = values.map((v) => calculateEntropy(v));
    const charset = analyzeCharset(values[0]);
    const patternAnalysis = detectPatterns(tokens);

    return {
      samples: tokens.length,
      tokenName: tokenName || tokens[0].name,
      charsetAnalysis: charset,
      entropy: {
        min: Math.min(...entropies),
        max: Math.max(...entropies),
        avg: entropies.reduce((a, b) => a + b, 0) / entropies.length,
        totalBits: totalEntropyBits(values[0]),
        recommendation: getEntropyRecommendation(charset, entropies),
      },
      patterns: patternAnalysis,
      summary: generateSummary(charset, entropies, patternAnalysis),
    };
  }

  function getEntropyRecommendation(charset, entropies) {
    const avg = entropies.reduce((a, b) => a + b, 0) / entropies.length;
    if (charset.encoding === "hex" && avg >= 3.8) return "GOOD";
    if (charset.encoding === "base64" && avg >= 5.5) return "GOOD";
    if (avg >= 4.5) return "ACCEPTABLE";
    if (avg >= 3.0) return "WEAK";
    return "CRITICAL";
  }

  function generateSummary(charset, entropies, patterns) {
    const issues = [];
    const avg = entropies.reduce((a, b) => a + b, 0) / entropies.length;

    if (avg < 3.0) issues.push("Critically low entropy - tokens are likely predictable");
    if (charset.length < 16) issues.push("Token length is short (< 16 chars)");
    if (patterns.patterns.length > 0) {
      patterns.patterns.forEach((p) => issues.push(p.message));
    }

    return {
      risk: issues.length === 0 ? "low" : issues.some((i) => i.includes("Critical") || i.includes("sequential")) ? "critical" : "high",
      issues,
      recommendation: issues.length === 0
        ? "Token generation appears cryptographically sound"
        : "Token generation has weaknesses that may allow prediction or brute-force",
    };
  }

  function getSamples() {
    return [..._tokens];
  }

  function clearSamples() {
    _tokens = [];
  }

  function getTokenNames() {
    return [...new Set(_tokens.map((t) => t.name))];
  }

  return {
    calculateEntropy,
    analyzeCharset,
    detectPatterns,
    addSample,
    collectFromHeaders,
    startWatching,
    stopWatching,
    isWatching,
    analyze,
    getSamples,
    clearSamples,
    getTokenNames,
  };
})();
