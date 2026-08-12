/**
 * Reticle - Retire.js-Style Library Vulnerability Scanner
 * Detects JS libraries by filename, version strings, and code patterns.
 * Maps to known CVEs with NIST-aligned severity (based on CVSS scores).
 *
 * Severity alignment:
 * - Critical (CVSS 9.0-10.0): RCE, prototype pollution with known exploit chains
 * - High (CVSS 7.0-8.9): XSS in widely-used libraries, auth bypass
 * - Medium (CVSS 4.0-6.9): ReDoS, info disclosure, limited XSS
 * - Low (CVSS 0.1-3.9): DoS requiring specific conditions, minor info leak
 */

const RetireJS = (() => {
  // Comprehensive library detection + vulnerability database
  const LIBRARY_DB = [
    {
      name: "jQuery",
      detectors: [
        { type: "filename", pattern: /jquery[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /jQuery v(\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /jquery.*version.*?["'](\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "1.9.0", cve: "CVE-2012-6708", cvss: 6.1, severity: "medium", title: "XSS via selector interpretation", cwe: "CWE-79" },
        { below: "1.12.0", cve: "CVE-2015-9251", cvss: 6.1, severity: "medium", title: "XSS in cross-domain ajax with dataType", cwe: "CWE-79" },
        { below: "3.0.0", cve: "CVE-2019-11358", cvss: 6.1, severity: "medium", title: "Prototype pollution in extend()", cwe: "CWE-1321" },
        { below: "3.4.0", cve: "CVE-2020-7656", cvss: 6.1, severity: "medium", title: "XSS in load() when ajax response has no dataType", cwe: "CWE-79" },
        { below: "3.5.0", cve: "CVE-2020-11022", cvss: 6.1, severity: "medium", title: "XSS in htmlPrefilter regex", cwe: "CWE-79" },
        { below: "3.5.0", cve: "CVE-2020-11023", cvss: 6.1, severity: "medium", title: "XSS in html() using option element", cwe: "CWE-79" },
      ],
    },
    {
      name: "Lodash",
      detectors: [
        { type: "filename", pattern: /lodash[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /lodash.*?(\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "4.17.5", cve: "CVE-2018-3721", cvss: 6.5, severity: "medium", title: "Prototype pollution in merge/defaults", cwe: "CWE-1321" },
        { below: "4.17.11", cve: "CVE-2019-1010266", cvss: 6.5, severity: "medium", title: "Regular expression DoS", cwe: "CWE-400" },
        { below: "4.17.12", cve: "CVE-2019-10744", cvss: 9.1, severity: "critical", title: "Prototype pollution via defaultsDeep", cwe: "CWE-1321" },
        { below: "4.17.20", cve: "CVE-2020-8203", cvss: 7.4, severity: "high", title: "Prototype pollution via zipObjectDeep", cwe: "CWE-1321" },
        { below: "4.17.21", cve: "CVE-2021-23337", cvss: 7.2, severity: "high", title: "Command injection in template()", cwe: "CWE-77" },
      ],
    },
    {
      name: "AngularJS",
      detectors: [
        { type: "filename", pattern: /angular[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /angular.*?v(\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "1.2.0", cve: "CVE-2020-7676", cvss: 5.4, severity: "medium", title: "XSS via SVG attributes", cwe: "CWE-79" },
        { below: "1.5.0", cve: "Multiple", cvss: 7.5, severity: "high", title: "Sandbox bypass (multiple vectors)", cwe: "CWE-79" },
        { below: "1.6.0", cve: "Multiple", cvss: 7.5, severity: "high", title: "Multiple sandbox escape vulnerabilities", cwe: "CWE-79" },
        { below: "1.6.9", cve: "CVE-2019-10768", cvss: 7.5, severity: "high", title: "Prototype pollution via merge()", cwe: "CWE-1321" },
        { below: "1.8.0", cve: "CVE-2022-25869", cvss: 6.1, severity: "medium", title: "XSS via $sanitize service", cwe: "CWE-79" },
      ],
    },
    {
      name: "Bootstrap",
      detectors: [
        { type: "filename", pattern: /bootstrap[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /Bootstrap v(\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "3.4.0", cve: "CVE-2018-14040", cvss: 6.1, severity: "medium", title: "XSS in collapse data-parent", cwe: "CWE-79" },
        { below: "3.4.0", cve: "CVE-2018-14042", cvss: 6.1, severity: "medium", title: "XSS in tooltip data-container", cwe: "CWE-79" },
        { below: "3.4.1", cve: "CVE-2019-8331", cvss: 6.1, severity: "medium", title: "XSS in tooltip/popover template", cwe: "CWE-79" },
        { below: "4.3.1", cve: "CVE-2019-8331", cvss: 6.1, severity: "medium", title: "XSS in tooltip/popover template", cwe: "CWE-79" },
      ],
    },
    {
      name: "Moment.js",
      detectors: [
        { type: "filename", pattern: /moment[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /moment.*?version.*?['"](\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "2.29.2", cve: "CVE-2022-24785", cvss: 7.5, severity: "high", title: "Path traversal in locale", cwe: "CWE-22" },
        { below: "2.29.4", cve: "CVE-2022-31129", cvss: 7.5, severity: "high", title: "ReDoS in string parsing", cwe: "CWE-1333" },
      ],
    },
    {
      name: "Handlebars",
      detectors: [
        { type: "filename", pattern: /handlebars[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /Handlebars.*?(\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "4.7.7", cve: "CVE-2021-23369", cvss: 9.8, severity: "critical", title: "RCE via template compilation", cwe: "CWE-94" },
        { below: "4.7.7", cve: "CVE-2021-23383", cvss: 9.8, severity: "critical", title: "Prototype pollution leading to RCE", cwe: "CWE-1321" },
      ],
    },
    {
      name: "Vue.js",
      detectors: [
        { type: "filename", pattern: /vue[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /Vue\.version\s*=\s*['"](\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "2.5.17", cve: "CVE-2018-11235", cvss: 6.1, severity: "medium", title: "XSS in SSR with user-controlled URLs", cwe: "CWE-79" },
      ],
    },
    {
      name: "React",
      detectors: [
        { type: "filename", pattern: /react[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /React.*?version.*?['"](\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "0.14.0", cve: "CVE-2018-6341", cvss: 6.1, severity: "medium", title: "XSS in SSR via attribute injection", cwe: "CWE-79" },
      ],
    },
    {
      name: "DOMPurify",
      detectors: [
        { type: "filename", pattern: /purify[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /DOMPurify.*?(\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "2.0.17", cve: "CVE-2020-26870", cvss: 6.1, severity: "medium", title: "Mutation XSS bypass", cwe: "CWE-79" },
        { below: "2.3.1", cve: "CVE-2021-23648", cvss: 6.1, severity: "medium", title: "Sanitization bypass via namespace", cwe: "CWE-79" },
      ],
    },
    {
      name: "Underscore.js",
      detectors: [
        { type: "filename", pattern: /underscore[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /Underscore.*?(\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "1.13.6", cve: "CVE-2021-25949", cvss: 7.2, severity: "high", title: "Arbitrary code execution in template()", cwe: "CWE-94" },
      ],
    },
    {
      name: "Axios",
      detectors: [
        { type: "filename", pattern: /axios[.-](\d+\.\d+\.\d+)/i },
        { type: "content", pattern: /axios.*?version.*?['"](\d+\.\d+\.\d+)/i },
      ],
      vulnerabilities: [
        { below: "0.21.1", cve: "CVE-2021-3749", cvss: 7.5, severity: "high", title: "ReDoS in trim()", cwe: "CWE-1333" },
        { below: "1.6.0", cve: "CVE-2023-45857", cvss: 6.5, severity: "medium", title: "CSRF token exposure via cross-domain redirect", cwe: "CWE-352" },
      ],
    },
  ];

  /**
   * Scan a JS file content for known vulnerable libraries.
   */
  function scanContent(content, sourceUrl) {
    const detected = [];

    for (const lib of LIBRARY_DB) {
      for (const detector of lib.detectors) {
        let match = null;

        if (detector.type === "filename" && sourceUrl) {
          match = sourceUrl.match(detector.pattern);
        } else if (detector.type === "content") {
          match = content.match(detector.pattern);
        }

        if (match && match[1]) {
          const version = match[1];
          const vulns = lib.vulnerabilities.filter((v) => compareVersions(version, v.below) < 0);

          if (vulns.length > 0 || true) { // Report detection even without vulns
            detected.push({
              library: lib.name,
              version,
              source: sourceUrl || "inline",
              detectedBy: detector.type,
              vulnerabilities: vulns,
              outdated: isOutdated(lib.name, version),
            });
          }
          break; // Don't double-detect same library
        }
      }
    }

    return detected;
  }

  /**
   * Scan a URL by fetching its content.
   */
  async function scanUrl(url) {
    try {
      const resp = await fetch(url, { signal: AbortSignal.timeout(10000) });
      const content = await resp.text();
      return scanContent(content, url);
    } catch (e) {
      return [];
    }
  }

  /**
   * Scan all scripts on a page.
   */
  async function scanPage(scriptUrls) {
    const allDetected = [];
    for (const url of scriptUrls) {
      const detected = await scanUrl(url);
      allDetected.push(...detected);
    }
    return allDetected;
  }

  /**
   * Convert scan results to findings.
   */
  function toFindings(results, pageUrl) {
    const findings = [];

    for (const detection of results) {
      for (const vuln of detection.vulnerabilities) {
        findings.push({
          severity: vuln.severity,
          category: "Vulnerable JavaScript Library",
          title: `${detection.library} ${detection.version} - ${vuln.title}`,
          description: `The page includes ${detection.library} version ${detection.version}, which is affected by ${vuln.cve} (CVSS ${vuln.cvss}). ${vuln.cwe}`,
          url: pageUrl || detection.source,
          evidence: `Library: ${detection.library}\nVersion: ${detection.version}\nCVE: ${vuln.cve}\nCVSS: ${vuln.cvss}\nCWE: ${vuln.cwe}\nAffects versions below: ${vuln.below}\nSource: ${detection.source}`,
          module: "retire-js",
        });
      }

      if (detection.outdated && detection.vulnerabilities.length === 0) {
        findings.push({
          severity: "low",
          category: "Outdated JavaScript Library",
          title: `${detection.library} ${detection.version} is outdated`,
          description: `${detection.library} ${detection.version} is significantly behind the current stable release. While no specific CVEs are mapped, outdated libraries accumulate undisclosed vulnerabilities.`,
          url: pageUrl || detection.source,
          evidence: `Library: ${detection.library}\nVersion: ${detection.version}\nSource: ${detection.source}`,
          module: "retire-js",
        });
      }
    }

    return findings;
  }

  function compareVersions(a, b) {
    const pa = a.split(".").map(Number);
    const pb = b.split(".").map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const na = pa[i] || 0;
      const nb = pb[i] || 0;
      if (na < nb) return -1;
      if (na > nb) return 1;
    }
    return 0;
  }

  function isOutdated(name, version) {
    // Current stable versions (approximate)
    const current = {
      "jQuery": "3.7.0", "Lodash": "4.17.21", "AngularJS": "1.8.3",
      "Bootstrap": "5.3.0", "Moment.js": "2.30.0", "Vue.js": "3.4.0",
      "React": "18.2.0", "Handlebars": "4.7.8", "Axios": "1.6.0",
    };
    if (current[name]) {
      const parts = version.split(".").map(Number);
      const curParts = current[name].split(".").map(Number);
      // Outdated if major version is 2+ behind
      return curParts[0] - parts[0] >= 2;
    }
    return false;
  }

  return { scanContent, scanUrl, scanPage, toFindings, LIBRARY_DB, compareVersions };
})();
