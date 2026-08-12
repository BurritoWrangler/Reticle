/**
 * Reticle - Technology Fingerprinting Module
 * Identifies frameworks, CMS, servers, JS libraries, and versions.
 * Cross-references with known vulnerability databases.
 */

const TechFingerprint = (() => {
  // Fingerprint rules: check headers, HTML patterns, cookies, JS globals
  const SIGNATURES = {
    servers: [
      { name: "Apache", header: "server", pattern: /Apache\/?([0-9.]+)?/i },
      { name: "Nginx", header: "server", pattern: /nginx\/?([0-9.]+)?/i },
      { name: "IIS", header: "server", pattern: /Microsoft-IIS\/?([0-9.]+)?/i },
      { name: "LiteSpeed", header: "server", pattern: /LiteSpeed/i },
      { name: "Cloudflare", header: "server", pattern: /cloudflare/i },
      { name: "Express", header: "x-powered-by", pattern: /Express/i },
    ],
    frameworks: [
      { name: "ASP.NET", header: "x-aspnet-version", pattern: /([0-9.]+)/ },
      { name: "ASP.NET MVC", header: "x-aspnetmvc-version", pattern: /([0-9.]+)/ },
      { name: "PHP", header: "x-powered-by", pattern: /PHP\/?([0-9.]+)?/i },
      { name: "Django", body: /csrfmiddlewaretoken|__admin_media_prefix__/i },
      { name: "Ruby on Rails", header: "x-runtime", pattern: /[0-9.]+/ },
      { name: "Ruby on Rails", body: /csrf-token.*authenticity_token/i },
      { name: "Laravel", cookie: "laravel_session" },
      { name: "Spring", header: "x-application-context", pattern: /.+/ },
      { name: "Flask", header: "server", pattern: /Werkzeug/i },
      { name: "Next.js", header: "x-powered-by", pattern: /Next\.js/i },
      { name: "Nuxt.js", body: /__NUXT__|_nuxt/i },
    ],
    cms: [
      { name: "WordPress", body: /wp-content|wp-includes|wp-json/i, version: /content="WordPress ([0-9.]+)"/ },
      { name: "Drupal", body: /Drupal\.settings|drupal\.js/i, header: "x-generator", pattern: /Drupal\s*([0-9.]+)?/i },
      { name: "Joomla", body: /\/media\/jui\/|com_content/i, version: /<meta name="generator" content="Joomla! ([0-9.]+)"/ },
      { name: "Magento", body: /\/skin\/frontend\/|Mage\.Cookies/i },
      { name: "Shopify", body: /cdn\.shopify\.com/i },
      { name: "Ghost", body: /ghost-(?:url|api)/i },
    ],
    jsLibraries: [
      { name: "jQuery", body: /jquery[.-]([0-9.]+)(?:\.min)?\.js/i },
      { name: "React", body: /react(?:\.production|\.development)?[.-]([0-9.]+)/i },
      { name: "Angular", body: /angular[.-]([0-9.]+)/i },
      { name: "AngularJS", body: /angular(?:\.min)?\.js.*?([0-9]+\.[0-9]+\.[0-9]+)/i },
      { name: "Vue.js", body: /vue(?:\.runtime)?(?:\.global)?(?:\.min)?\.js.*?([0-9.]+)?/i },
      { name: "Bootstrap", body: /bootstrap[.-]([0-9.]+)/i },
      { name: "Lodash", body: /lodash(?:\.min)?\.js.*?([0-9.]+)?/i },
      { name: "Moment.js", body: /moment(?:\.min)?\.js/i },
      { name: "Axios", body: /axios(?:\.min)?\.js/i },
      { name: "Underscore", body: /underscore(?:\.min)?\.js/i },
    ],
    security: [
      { name: "reCAPTCHA", body: /recaptcha|grecaptcha/i },
      { name: "Cloudflare WAF", header: "cf-ray", pattern: /.+/ },
      { name: "AWS WAF", header: "x-amzn-requestid", pattern: /.+/ },
      { name: "ModSecurity", header: "server", pattern: /mod_security|NOYB/i },
    ],
  };

  // Known vulnerable versions (simplified - real tool would use a CVE database)
  const KNOWN_VULNS = {
    "jQuery": [
      { below: "3.5.0", cve: "CVE-2020-11022", severity: "medium", title: "XSS in jQuery.htmlPrefilter" },
      { below: "3.0.0", cve: "CVE-2015-9251", severity: "medium", title: "XSS in cross-domain ajax requests" },
    ],
    "AngularJS": [
      { below: "1.6.9", cve: "CVE-2019-10768", severity: "high", title: "Prototype pollution" },
      { below: "1.6.0", cve: "Multiple", severity: "high", title: "Sandbox bypass (multiple)" },
    ],
    "Bootstrap": [
      { below: "3.4.1", cve: "CVE-2019-8331", severity: "medium", title: "XSS in tooltip/popover" },
    ],
    "Lodash": [
      { below: "4.17.21", cve: "CVE-2021-23337", severity: "high", title: "Command injection in template" },
      { below: "4.17.12", cve: "CVE-2019-10744", severity: "critical", title: "Prototype pollution" },
    ],
    "Apache": [
      { below: "2.4.52", cve: "CVE-2021-44790", severity: "critical", title: "Buffer overflow in mod_lua" },
    ],
    "Nginx": [
      { below: "1.20.2", cve: "CVE-2021-23017", severity: "high", title: "DNS resolver vulnerability" },
    ],
    "WordPress": [
      { below: "6.0", cve: "Multiple", severity: "high", title: "Multiple XSS and SQLi vulnerabilities" },
    ],
  };

  /**
   * Fingerprint a target from response data.
   * @param {object} data - { url, headers: [{name, value}], body, cookies }
   */
  function fingerprint(data) {
    const detected = [];

    const headerMap = {};
    (data.headers || []).forEach((h) => {
      headerMap[h.name.toLowerCase()] = h.value;
    });

    for (const [category, rules] of Object.entries(SIGNATURES)) {
      for (const rule of rules) {
        let match = null;
        let version = null;

        if (rule.header && headerMap[rule.header]) {
          match = headerMap[rule.header].match(rule.pattern);
          if (match) version = match[1] || null;
        }

        if (!match && rule.body && data.body) {
          match = data.body.match(rule.body);
          if (match && rule.version && data.body) {
            const vMatch = data.body.match(rule.version);
            if (vMatch) version = vMatch[1];
          }
        }

        if (!match && rule.cookie && data.cookies) {
          if (data.cookies.includes(rule.cookie)) {
            match = [rule.cookie];
          }
        }

        if (match) {
          // Avoid duplicate detections
          if (!detected.find((d) => d.name === rule.name)) {
            detected.push({
              name: rule.name,
              category,
              version,
              evidence: match[0].substring(0, 100),
              vulnerabilities: checkVulnerabilities(rule.name, version),
            });
          }
        }
      }
    }

    return detected;
  }

  /**
   * Check detected tech against known vulnerabilities.
   */
  function checkVulnerabilities(name, version) {
    if (!version || !KNOWN_VULNS[name]) return [];

    const vulns = [];
    for (const vuln of KNOWN_VULNS[name]) {
      if (compareVersions(version, vuln.below) < 0) {
        vulns.push(vuln);
      }
    }
    return vulns;
  }

  /**
   * Simple semantic version comparison.
   * Returns -1 if a < b, 0 if equal, 1 if a > b.
   */
  function compareVersions(a, b) {
    const pa = a.split(".").map(Number);
    const pb = b.split(".").map(Number);
    const len = Math.max(pa.length, pb.length);

    for (let i = 0; i < len; i++) {
      const na = pa[i] || 0;
      const nb = pb[i] || 0;
      if (na < nb) return -1;
      if (na > nb) return 1;
    }
    return 0;
  }

  /**
   * Fingerprint a URL by fetching it and analyzing the response.
   */
  async function fingerprintUrl(url) {
    try {
      const resp = await fetch(url, { credentials: "include", signal: AbortSignal.timeout(10000) });
      const body = await resp.text();
      const headers = [];
      resp.headers.forEach((value, name) => headers.push({ name, value }));
      const cookies = headers.filter((h) => h.name.toLowerCase() === "set-cookie").map((h) => h.value).join("; ");

      const detected = fingerprint({ url, headers, body, cookies });
      return { url, technologies: detected };
    } catch (e) {
      return { url, error: e.message, technologies: [] };
    }
  }

  /**
   * Convert fingerprint results to findings.
   */
  function toFindings(result) {
    const findings = [];

    for (const tech of (result.technologies || [])) {
      // Report vulnerable versions
      for (const vuln of (tech.vulnerabilities || [])) {
        findings.push({
          severity: vuln.severity,
          category: "Vulnerable Technology",
          title: `${tech.name} ${tech.version} - ${vuln.title}`,
          description: `Detected ${tech.name} version ${tech.version}, which is below ${vuln.below} and affected by ${vuln.cve}.`,
          url: result.url,
          evidence: `Technology: ${tech.name}\nVersion: ${tech.version}\nCVE: ${vuln.cve}\nAffects versions below: ${vuln.below}`,
          module: "fingerprint",
        });
      }

      // Report version disclosure
      if (tech.version && tech.category === "servers") {
        findings.push({
          severity: "info",
          category: "Version Disclosure",
          title: `${tech.name} version ${tech.version} disclosed`,
          description: `Server version information is exposed in HTTP headers.`,
          url: result.url,
          evidence: `${tech.name} ${tech.version}`,
          module: "fingerprint",
        });
      }
    }

    return findings;
  }

  return { fingerprint, fingerprintUrl, toFindings, checkVulnerabilities, compareVersions };
})();
