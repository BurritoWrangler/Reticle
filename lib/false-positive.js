/**
 * Reticle - False Positive Filter
 * Confidence scoring, confirmation logic, deduplication, and suppression rules.
 * Ensures only actionable, high-confidence findings reach the operator's report.
 */

const FalsePositiveFilter = (() => {

  // Suppression rules: known patterns that generate noise
  const SUPPRESSION_RULES = [
    // Generic error pages that match SQL patterns
    { category: "SQL Injection", bodyPattern: /custom error page|friendly error/i, reason: "Generic error page" },
    // Security headers on CDN/static resources
    { category: "Missing Security Header", urlPattern: /\.(js|css|png|jpg|gif|svg|woff|ico)(\?|$)/i, reason: "Static resource" },
    // Cookie flags on tracking/analytics cookies
    { category: "Cookie Security", evidencePattern: /(_ga|_gid|_fbp|_gcl|hubspot)/i, reason: "Analytics cookie" },
    // CORS wildcard on public APIs that intentionally allow all origins
    { category: "CORS Misconfiguration", evidencePattern: /fonts\.googleapis|cdn\.|cloudflare/i, reason: "Public CDN/font service" },
    // Info-level findings on well-known services
    { severity: "info", urlPattern: /(googleapis|cloudflare|cloudfront|akamai|fastly)/i, reason: "Third-party service" },
  ];

  // Confidence scoring weights
  const CONFIDENCE_FACTORS = {
    // Positive factors (increase confidence)
    confirmed_twice: 30,       // Finding confirmed with secondary payload
    unique_marker: 25,         // Custom unique marker appeared in output
    error_message: 20,         // Specific error message (not generic)
    behavioral_diff: 15,       // Clear behavioral difference vs baseline
    status_change: 15,         // HTTP status code changed meaningfully
    timing_confirmed: 25,      // Timing-based finding confirmed multiple times

    // Negative factors (decrease confidence)
    generic_error: -20,        // Generic error page (could be any bad input)
    same_response: -30,        // Response identical to baseline
    common_false_positive: -25, // Known FP pattern
    low_size_diff: -10,        // Size difference too small to be meaningful
    static_content: -15,       // Finding on static/cached content
  };

  /**
   * Evaluate a finding for false positives.
   * Returns { suppressed: bool, confidence: number (0-100), reason: string }
   */
  function evaluate(finding) {
    // Check suppression rules first
    for (const rule of SUPPRESSION_RULES) {
      if (rule.category && finding.category !== rule.category) continue;
      if (rule.severity && finding.severity !== rule.severity) continue;

      if (rule.urlPattern && rule.urlPattern.test(finding.url)) {
        return { suppressed: true, confidence: 0, reason: rule.reason };
      }
      if (rule.bodyPattern && rule.bodyPattern.test(finding.description)) {
        return { suppressed: true, confidence: 0, reason: rule.reason };
      }
      if (rule.evidencePattern && rule.evidencePattern.test(finding.evidence || "")) {
        return { suppressed: true, confidence: 0, reason: rule.reason };
      }
    }

    // Calculate confidence score
    let confidence = 50; // Start at neutral

    // Module-specific confidence adjustments
    confidence += getModuleConfidence(finding);

    // Evidence-based adjustments
    if (finding.evidence) {
      // Confirmed findings get a boost
      if (/confirmed|verified|secondary payload/i.test(finding.evidence)) {
        confidence += CONFIDENCE_FACTORS.confirmed_twice;
      }
      if (/unique marker|pscope[a-z0-9]/i.test(finding.evidence)) {
        confidence += CONFIDENCE_FACTORS.unique_marker;
      }
    }

    // Severity-specific thresholds
    const threshold = getConfidenceThreshold(finding.severity);

    // Clamp confidence to 0-100
    confidence = Math.max(0, Math.min(100, confidence));

    // Suppress if below threshold for severity
    if (confidence < threshold) {
      return { suppressed: true, confidence, reason: `Below confidence threshold (${confidence} < ${threshold})` };
    }

    return { suppressed: false, confidence, reason: null };
  }

  /**
   * Module-specific confidence scoring.
   */
  function getModuleConfidence(finding) {
    let adj = 0;
    const mod = finding.module || "";
    const cat = finding.category || "";

    // Auto-scan findings with confirmation get high confidence
    if (mod === "auto-scan" && /confirmed/i.test(finding.evidence || "")) {
      adj += 20;
    }

    // Critical findings from active testing modules are typically higher confidence
    if (finding.severity === "critical") {
      if (/sqli|command|xxe|ssti|deserial/i.test(cat)) {
        adj += 15; // These are specific enough to be high-confidence
      }
    }

    // Passive findings are informational - lower confidence for action
    if (mod === "passive") {
      adj -= 5;
    }

    // Fingerprint version findings are factual (high confidence)
    if (mod === "fingerprint") {
      adj += 20;
    }

    // IDOR findings need careful interpretation
    if (/idor/i.test(cat)) {
      adj -= 10; // Higher FP rate, needs operator verification
    }

    return adj;
  }

  /**
   * Get minimum confidence threshold for a severity level.
   * Higher severity = higher threshold (we need to be more sure).
   */
  function getConfidenceThreshold(severity) {
    switch (severity) {
      case "critical": return 40;  // Critical findings: moderate threshold (they're usually specific)
      case "high": return 35;
      case "medium": return 30;
      case "low": return 20;
      case "info": return 10;
      default: return 30;
    }
  }

  /**
   * Deduplicate findings - check if a finding is essentially a duplicate of an existing one.
   * Returns true if it should be suppressed as a duplicate.
   */
  function isDuplicate(finding, existingFindings) {
    return existingFindings.some((existing) => {
      // Same title + URL = definite duplicate
      if (existing.title === finding.title && existing.url === finding.url) return true;

      // Same category + same URL + same parameter = likely duplicate
      if (existing.category === finding.category &&
          existing.url === finding.url &&
          extractParam(existing.evidence) === extractParam(finding.evidence)) {
        return true;
      }

      return false;
    });
  }

  /**
   * Extract parameter name from evidence string for dedup comparison.
   */
  function extractParam(evidence) {
    if (!evidence) return null;
    const match = evidence.match(/Parameter:\s*(\S+)/i);
    return match ? match[1] : null;
  }

  /**
   * Check if a finding represents a real, actionable vulnerability.
   * Used for report-quality filtering.
   */
  function isReportWorthy(finding) {
    // Always include critical confirmed findings
    if (finding.severity === "critical" && (finding.confidence || 50) >= 60) return true;

    // High severity with decent confidence
    if (finding.severity === "high" && (finding.confidence || 50) >= 50) return true;

    // Medium needs higher confidence for report inclusion
    if (finding.severity === "medium" && (finding.confidence || 50) >= 55) return true;

    // Low/info only if explicitly confirmed
    if (finding.severity === "low" && (finding.confidence || 50) >= 70) return true;

    // Info findings: only version disclosure and exposed schemas
    if (finding.severity === "info") {
      if (/version|schema|endpoint|api.*exposed/i.test(finding.title)) return true;
      return false;
    }

    return (finding.confidence || 50) >= 45;
  }

  /**
   * Filter a full findings list for report output.
   * Returns only actionable, high-confidence findings suitable for customer delivery.
   */
  function filterForReport(findings) {
    return findings.filter((f) => {
      // Skip false_positive marked ones
      if (f.status === "false_positive") return false;

      // Apply report-worthiness check
      return isReportWorthy(f);
    });
  }

  /**
   * Add a custom suppression rule.
   */
  function addSuppressionRule(rule) {
    SUPPRESSION_RULES.push(rule);
  }

  /**
   * Get suppression rules for display.
   */
  function getSuppressionRules() {
    return [...SUPPRESSION_RULES];
  }

  return {
    evaluate,
    isDuplicate,
    isReportWorthy,
    filterForReport,
    addSuppressionRule,
    getSuppressionRules,
    CONFIDENCE_FACTORS,
  };
})();
