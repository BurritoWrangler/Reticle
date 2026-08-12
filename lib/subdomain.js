/**
 * Reticle - Subdomain Discovery Module
 * Discovers subdomains via Certificate Transparency logs, common prefix brute-force,
 * and checks for dangling CNAMEs (subdomain takeover candidates).
 */

const SubdomainDiscovery = (() => {
  let _running = false;
  let _aborted = false;

  const COMMON_PREFIXES = [
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test", "beta",
    "app", "portal", "blog", "shop", "store", "cdn", "media", "static",
    "assets", "img", "images", "docs", "help", "support", "status",
    "monitor", "dashboard", "internal", "intranet", "vpn", "remote",
    "git", "gitlab", "github", "jenkins", "ci", "cd", "deploy",
    "db", "database", "mysql", "postgres", "redis", "mongo", "elastic",
    "search", "es", "kibana", "grafana", "prometheus",
    "auth", "sso", "login", "oauth", "id", "identity",
    "mx", "smtp", "pop", "imap", "webmail",
    "ns1", "ns2", "dns", "ns",
    "s3", "aws", "cloud", "gcp", "azure",
    "sandbox", "demo", "preview", "uat", "qa", "preprod", "prod",
    "old", "new", "v2", "legacy", "backup", "bak",
    "m", "mobile", "wap",
    "ws", "websocket", "socket", "realtime",
    "pay", "payment", "billing", "invoice",
    "crm", "erp", "hr", "wiki", "confluence", "jira",
  ];

  // Services known for subdomain takeover
  const TAKEOVER_FINGERPRINTS = [
    { cname: ".s3.amazonaws.com", service: "AWS S3", indicator: "NoSuchBucket" },
    { cname: ".herokuapp.com", service: "Heroku", indicator: "No such app" },
    { cname: ".ghost.io", service: "Ghost", indicator: "Site not found" },
    { cname: ".github.io", service: "GitHub Pages", indicator: "There isn't a GitHub Pages site here" },
    { cname: ".shopify.com", service: "Shopify", indicator: "Sorry, this shop is currently unavailable" },
    { cname: ".tumblr.com", service: "Tumblr", indicator: "There's nothing here" },
    { cname: ".wpengine.com", service: "WPEngine", indicator: "Site not found" },
    { cname: ".zendesk.com", service: "Zendesk", indicator: "Help Center Closed" },
    { cname: ".surge.sh", service: "Surge", indicator: "project not found" },
    { cname: ".netlify.app", service: "Netlify", indicator: "Not Found" },
    { cname: ".fly.dev", service: "Fly.io", indicator: "Not Found" },
    { cname: ".azurewebsites.net", service: "Azure", indicator: "404 Web Site not found" },
    { cname: ".cloudfront.net", service: "CloudFront", indicator: "Bad Request" },
  ];

  /**
   * Query Certificate Transparency logs for subdomains.
   * Uses crt.sh public API.
   */
  async function queryCTLogs(domain) {
    const subdomains = new Set();
    try {
      const resp = await fetch(
        `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`,
        { signal: AbortSignal.timeout(30000) }
      );
      if (resp.ok) {
        const data = await resp.json();
        for (const entry of data) {
          const names = (entry.name_value || "").split("\n");
          for (const name of names) {
            const clean = name.trim().toLowerCase().replace(/^\*\./, "");
            if (clean.endsWith(domain) && clean !== domain) {
              subdomains.add(clean);
            }
          }
        }
      }
    } catch (e) {
      // CT log query failed, continue with other methods
    }
    return [...subdomains];
  }

  /**
   * Brute-force common subdomain prefixes by attempting HTTP connections.
   */
  async function bruteForce(domain, prefixes = null, options = {}) {
    const results = [];
    const toTest = prefixes || COMMON_PREFIXES;
    const timeout = options.timeout || 5000;

    for (const prefix of toTest) {
      if (_aborted) break;

      const subdomain = `${prefix}.${domain}`;
      try {
        const resp = await fetch(`https://${subdomain}/`, {
          method: "HEAD",
          signal: AbortSignal.timeout(timeout),
          redirect: "manual",
        });
        results.push({
          subdomain,
          alive: true,
          status: resp.status,
          https: true,
        });
      } catch (e) {
        // Try HTTP
        try {
          const resp = await fetch(`http://${subdomain}/`, {
            method: "HEAD",
            signal: AbortSignal.timeout(timeout),
            redirect: "manual",
          });
          results.push({
            subdomain,
            alive: true,
            status: resp.status,
            https: false,
          });
        } catch (e2) {
          // Not resolvable or unreachable
        }
      }
    }

    return results;
  }

  /**
   * Check a list of subdomains for potential takeover vulnerabilities.
   */
  async function checkTakeover(subdomains) {
    const results = [];

    for (const subdomain of subdomains) {
      if (_aborted) break;

      try {
        const resp = await fetch(`http://${subdomain}/`, {
          signal: AbortSignal.timeout(5000),
          redirect: "follow",
        });
        const body = await resp.text();

        for (const fingerprint of TAKEOVER_FINGERPRINTS) {
          if (body.includes(fingerprint.indicator)) {
            results.push({
              subdomain,
              service: fingerprint.service,
              indicator: fingerprint.indicator,
              vulnerable: true,
            });
            break;
          }
        }
      } catch (e) {
        // Connection refused or DNS failure could also indicate dangling
        if (e.message && (e.message.includes("NXDOMAIN") || e.message.includes("not resolve"))) {
          results.push({
            subdomain,
            service: "Unknown",
            indicator: "DNS resolution failed (potential dangling CNAME)",
            vulnerable: true,
          });
        }
      }
    }

    return results;
  }

  /**
   * Full subdomain enumeration workflow.
   */
  async function enumerate(domain, options = {}) {
    _running = true;
    _aborted = false;

    const results = {
      domain,
      subdomains: [],
      alive: [],
      takeover: [],
      startTime: Date.now(),
    };

    // Phase 1: Certificate Transparency
    if (options.ct !== false) {
      const ctResults = await queryCTLogs(domain);
      results.subdomains.push(...ctResults);
    }

    if (_aborted) { _running = false; return results; }

    // Phase 2: Brute force common prefixes
    if (options.bruteForce !== false) {
      const bfResults = await bruteForce(domain, options.prefixes || null, options);
      results.alive.push(...bfResults);

      // Add brute-forced subdomains to the list
      bfResults.forEach((r) => {
        if (!results.subdomains.includes(r.subdomain)) {
          results.subdomains.push(r.subdomain);
        }
      });
    }

    if (_aborted) { _running = false; return results; }

    // Phase 3: Check for subdomain takeover
    if (options.takeover !== false) {
      const takeoverResults = await checkTakeover(results.subdomains.slice(0, 50));
      results.takeover = takeoverResults;
    }

    results.duration = Date.now() - results.startTime;
    _running = false;
    return results;
  }

  /**
   * Convert results to findings.
   */
  function toFindings(results) {
    const findings = [];

    for (const t of (results.takeover || [])) {
      if (t.vulnerable) {
        findings.push({
          severity: "high",
          category: "Subdomain Takeover",
          title: `Potential subdomain takeover: ${t.subdomain}`,
          description: `${t.subdomain} appears to point to ${t.service} but the resource is unclaimed.`,
          url: `http://${t.subdomain}`,
          evidence: `Service: ${t.service}\nIndicator: ${t.indicator}`,
          module: "subdomain",
        });
      }
    }

    return findings;
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }

  return { queryCTLogs, bruteForce, checkTakeover, enumerate, toFindings, isRunning, abort, COMMON_PREFIXES };
})();
