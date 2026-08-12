/**
 * Reticle - Diff-Based Detection Module
 * Compares baseline responses against injected/modified responses to detect
 * subtle behavioral changes that simple string matching would miss.
 */

const DiffDetector = (() => {

  /**
   * Compute a simple line-level diff between two strings.
   * Returns additions, removals, and unchanged lines.
   */
  function computeDiff(text1, text2) {
    const lines1 = text1.split("\n");
    const lines2 = text2.split("\n");

    // LCS-based diff (simplified for performance)
    const lcs = buildLCS(lines1, lines2);
    const diff = [];
    let i = 0, j = 0, k = 0;

    while (k < lcs.length) {
      while (i < lines1.length && lines1[i] !== lcs[k]) {
        diff.push({ type: "removed", line: lines1[i], lineNum: i + 1 });
        i++;
      }
      while (j < lines2.length && lines2[j] !== lcs[k]) {
        diff.push({ type: "added", line: lines2[j], lineNum: j + 1 });
        j++;
      }
      diff.push({ type: "unchanged", line: lcs[k] });
      i++; j++; k++;
    }

    while (i < lines1.length) {
      diff.push({ type: "removed", line: lines1[i], lineNum: i + 1 });
      i++;
    }
    while (j < lines2.length) {
      diff.push({ type: "added", line: lines2[j], lineNum: j + 1 });
      j++;
    }

    return diff;
  }

  /**
   * Build Longest Common Subsequence (optimized for reasonable-length responses).
   */
  function buildLCS(arr1, arr2) {
    // Limit to first 500 lines for performance
    const a = arr1.slice(0, 500);
    const b = arr2.slice(0, 500);

    const m = a.length;
    const n = b.length;
    const dp = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));

    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        if (a[i - 1] === b[j - 1]) {
          dp[i][j] = dp[i - 1][j - 1] + 1;
        } else {
          dp[i][j] = Math.max(dp[i - 1][j], dp[i][j - 1]);
        }
      }
    }

    // Backtrack to find LCS
    const lcs = [];
    let i = m, j = n;
    while (i > 0 && j > 0) {
      if (a[i - 1] === b[j - 1]) {
        lcs.unshift(a[i - 1]);
        i--; j--;
      } else if (dp[i - 1][j] > dp[i][j - 1]) {
        i--;
      } else {
        j--;
      }
    }

    return lcs;
  }

  /**
   * Compare two HTTP responses comprehensively.
   * Returns a detailed analysis of differences.
   */
  function compareResponses(baseline, modified, options = {}) {
    const analysis = {
      identical: false,
      statusDiff: null,
      sizeDiff: null,
      headerDiffs: [],
      bodyDiffs: {
        summary: null,
        additions: [],
        removals: [],
        significantChanges: [],
      },
      structuralChanges: [],
      securityRelevant: [],
      score: 0, // 0 = identical, higher = more different
    };

    if (!baseline || !modified) {
      return { ...analysis, error: "Missing response data" };
    }

    // Status code comparison
    if (baseline.statusCode !== modified.statusCode) {
      analysis.statusDiff = {
        baseline: baseline.statusCode,
        modified: modified.statusCode,
        significant: true,
      };
      analysis.score += 50;
    }

    // Size comparison
    const sizeDelta = (modified.size || modified.body?.length || 0) - (baseline.size || baseline.body?.length || 0);
    analysis.sizeDiff = {
      baseline: baseline.size || baseline.body?.length || 0,
      modified: modified.size || modified.body?.length || 0,
      delta: sizeDelta,
      percentChange: baseline.size ? ((sizeDelta / baseline.size) * 100).toFixed(1) : 0,
    };
    if (Math.abs(sizeDelta) > 100) analysis.score += 10;

    // Header comparison
    const bHeaders = normalizeHeaders(baseline.headers);
    const mHeaders = normalizeHeaders(modified.headers);

    for (const [name, value] of Object.entries(bHeaders)) {
      if (!mHeaders[name]) {
        analysis.headerDiffs.push({ name, type: "removed", baseline: value, modified: null });
        analysis.score += 5;
      } else if (mHeaders[name] !== value) {
        analysis.headerDiffs.push({ name, type: "changed", baseline: value, modified: mHeaders[name] });
        analysis.score += 3;
      }
    }
    for (const [name, value] of Object.entries(mHeaders)) {
      if (!bHeaders[name]) {
        analysis.headerDiffs.push({ name, type: "added", baseline: null, modified: value });
        analysis.score += 5;
      }
    }

    // Body comparison
    if (baseline.body && modified.body) {
      if (baseline.body === modified.body) {
        analysis.bodyDiffs.summary = "Bodies are identical";
      } else {
        const diff = computeDiff(baseline.body, modified.body);
        const additions = diff.filter((d) => d.type === "added");
        const removals = diff.filter((d) => d.type === "removed");

        analysis.bodyDiffs.summary = `${additions.length} lines added, ${removals.length} lines removed`;
        analysis.bodyDiffs.additions = additions.slice(0, 50); // Limit for memory
        analysis.bodyDiffs.removals = removals.slice(0, 50);
        analysis.score += Math.min(additions.length + removals.length, 100);

        // Detect significant content changes
        detectSignificantChanges(additions, removals, analysis);
      }
    }

    // Check for structural HTML changes
    if (baseline.body && modified.body) {
      detectStructuralChanges(baseline.body, modified.body, analysis);
    }

    // Detect security-relevant differences
    detectSecurityRelevance(baseline, modified, analysis);

    analysis.identical = analysis.score === 0;
    return analysis;
  }

  function normalizeHeaders(headers) {
    const map = {};
    if (Array.isArray(headers)) {
      headers.forEach((h) => {
        map[h.name.toLowerCase()] = h.value;
      });
    }
    return map;
  }

  function detectSignificantChanges(additions, removals, analysis) {
    // Error messages appearing
    const errorPatterns = [
      /error/i, /exception/i, /warning/i, /fatal/i, /stack.?trace/i,
      /syntax/i, /undefined/i, /null.?pointer/i,
    ];

    additions.forEach((add) => {
      errorPatterns.forEach((pattern) => {
        if (pattern.test(add.line)) {
          analysis.bodyDiffs.significantChanges.push({
            type: "error_appeared",
            severity: "high",
            content: add.line.substring(0, 200),
            description: "Error message appeared in modified response",
          });
        }
      });
    });

    // Reflected content (payload showing up in response)
    // Check if added lines contain common injection patterns
    const injectionIndicators = [
      /script/i, /onerror/i, /onload/i, /alert\(/i,
      /SELECT/i, /UNION/i, /DROP/i, /INSERT/i,
      /\.\.\/\.\.\//,
    ];

    additions.forEach((add) => {
      injectionIndicators.forEach((pattern) => {
        if (pattern.test(add.line)) {
          analysis.bodyDiffs.significantChanges.push({
            type: "injection_reflected",
            severity: "critical",
            content: add.line.substring(0, 200),
            description: "Potential injection payload reflected in response",
          });
        }
      });
    });

    // Sensitive data appearing
    const sensitivePatterns = [
      { pattern: /root:.*:0:0/i, label: "Unix passwd content" },
      { pattern: /\[boot loader\]/i, label: "Windows system file" },
      { pattern: /password/i, label: "Password reference" },
      { pattern: /api[_-]?key/i, label: "API key reference" },
    ];

    additions.forEach((add) => {
      sensitivePatterns.forEach(({ pattern, label }) => {
        if (pattern.test(add.line)) {
          analysis.bodyDiffs.significantChanges.push({
            type: "sensitive_data",
            severity: "critical",
            content: add.line.substring(0, 200),
            description: `Sensitive content appeared: ${label}`,
          });
        }
      });
    });
  }

  function detectStructuralChanges(body1, body2, analysis) {
    // Count key HTML elements
    const countElements = (html) => ({
      forms: (html.match(/<form/gi) || []).length,
      inputs: (html.match(/<input/gi) || []).length,
      scripts: (html.match(/<script/gi) || []).length,
      iframes: (html.match(/<iframe/gi) || []).length,
      links: (html.match(/<a\s/gi) || []).length,
    });

    const counts1 = countElements(body1);
    const counts2 = countElements(body2);

    for (const [element, count] of Object.entries(counts1)) {
      if (counts2[element] !== count) {
        analysis.structuralChanges.push({
          element,
          baseline: count,
          modified: counts2[element],
          description: `${element} count changed: ${count} → ${counts2[element]}`,
        });
      }
    }

    // New script tags are especially interesting
    if (counts2.scripts > counts1.scripts) {
      analysis.score += 30;
      analysis.securityRelevant.push({
        type: "new_scripts",
        severity: "high",
        description: `${counts2.scripts - counts1.scripts} new <script> tag(s) appeared`,
      });
    }

    // New iframes
    if (counts2.iframes > counts1.iframes) {
      analysis.score += 20;
      analysis.securityRelevant.push({
        type: "new_iframes",
        severity: "medium",
        description: `${counts2.iframes - counts1.iframes} new <iframe> tag(s) appeared`,
      });
    }
  }

  function detectSecurityRelevance(baseline, modified, analysis) {
    // Removed security headers
    const secHeaders = [
      "content-security-policy", "x-frame-options", "x-content-type-options",
      "strict-transport-security",
    ];

    const bHeaders = normalizeHeaders(baseline.headers);
    const mHeaders = normalizeHeaders(modified.headers);

    secHeaders.forEach((header) => {
      if (bHeaders[header] && !mHeaders[header]) {
        analysis.securityRelevant.push({
          type: "security_header_removed",
          severity: "medium",
          description: `Security header "${header}" removed in modified response`,
        });
        analysis.score += 15;
      }
    });

    // Status code went from error to success (bypass indicator)
    if (baseline.statusCode >= 400 && modified.statusCode >= 200 && modified.statusCode < 300) {
      analysis.securityRelevant.push({
        type: "access_bypass",
        severity: "critical",
        description: `Status changed from ${baseline.statusCode} (error) to ${modified.statusCode} (success) - possible access bypass`,
      });
      analysis.score += 80;
    }

    // New Set-Cookie in modified (session manipulation)
    const bCookies = (bHeaders["set-cookie"] || "").length;
    const mCookies = (mHeaders["set-cookie"] || "").length;
    if (mCookies > 0 && bCookies === 0) {
      analysis.securityRelevant.push({
        type: "new_session",
        severity: "medium",
        description: "New Set-Cookie header appeared in modified response",
      });
    }
  }

  /**
   * Batch compare: run a baseline and multiple modified requests, return analysis for each.
   */
  async function batchCompare(baselineResponse, modifiedResponses) {
    return modifiedResponses.map((modified, idx) => ({
      index: idx,
      analysis: compareResponses(baselineResponse, modified),
    }));
  }

  /**
   * Compute a similarity ratio between two strings (0 = completely different, 1 = identical).
   */
  function similarityRatio(str1, str2) {
    if (str1 === str2) return 1;
    if (!str1 || !str2) return 0;

    const longer = str1.length > str2.length ? str1 : str2;
    const shorter = str1.length > str2.length ? str2 : str1;

    if (longer.length === 0) return 1;

    // Use character frequency comparison for speed on large strings
    const freq1 = charFrequency(longer);
    const freq2 = charFrequency(shorter);

    let matching = 0;
    let total = 0;
    for (const [char, count] of Object.entries(freq1)) {
      total += count;
      matching += Math.min(count, freq2[char] || 0);
    }

    return matching / total;
  }

  function charFrequency(str) {
    const freq = {};
    for (const char of str) {
      freq[char] = (freq[char] || 0) + 1;
    }
    return freq;
  }

  /**
   * Quick check: is the response significantly different from baseline?
   * Returns true/false with a confidence score.
   */
  function isSignificantlyDifferent(baseline, modified, threshold = 0.1) {
    if (!baseline || !modified) return { different: true, confidence: 0 };

    const bBody = baseline.body || "";
    const mBody = modified.body || "";

    const ratio = similarityRatio(bBody, mBody);
    const different = ratio < (1 - threshold);

    return {
      different,
      similarity: ratio,
      confidence: Math.abs(ratio - (1 - threshold)),
      statusMatch: baseline.statusCode === modified.statusCode,
      sizeDelta: (mBody.length || 0) - (bBody.length || 0),
    };
  }

  return {
    computeDiff,
    compareResponses,
    batchCompare,
    similarityRatio,
    isSignificantlyDifferent,
  };
})();
