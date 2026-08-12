/**
 * Reticle - Spider/Crawler Module
 * Crawls within scope boundaries to discover endpoints, parameters, and forms.
 * Strictly respects scope - will not follow links outside defined boundaries.
 */

const Spider = (() => {
  let _running = false;
  let _aborted = false;
  let _visited = new Set();
  let _queue = [];
  let _sitemap = [];
  let _forms = [];
  let _parameters = new Map(); // url -> Set of param names
  let _listeners = [];

  const DEFAULT_CONFIG = {
    maxDepth: 5,
    maxPages: 200,
    delayMs: 300,
    respectRobotsTxt: true,
    followRedirects: true,
    parseJavaScript: false, // Extract URLs from JS (basic regex)
    userAgent: null, // null = use browser default
    excludePatterns: [
      /\.(jpg|jpeg|png|gif|svg|ico|webp|bmp)(\?|$)/i,
      /\.(css|woff|woff2|ttf|eot)(\?|$)/i,
      /\.(mp3|mp4|avi|mov|wmv)(\?|$)/i,
      /\.(pdf|doc|docx|xls|xlsx|zip|tar|gz)(\?|$)/i,
      /\/#$/,
      /^javascript:/i,
      /^mailto:/i,
      /^tel:/i,
      /^data:/i,
    ],
  };

  let _config = { ...DEFAULT_CONFIG };
  let _robotsDisallowed = new Set();

  function configure(config) {
    _config = { ...DEFAULT_CONFIG, ...config };
  }

  function isRunning() {
    return _running;
  }

  function abort() {
    _aborted = true;
  }

  function reset() {
    _visited.clear();
    _queue = [];
    _sitemap = [];
    _forms = [];
    _parameters.clear();
    _running = false;
    _aborted = false;
    _robotsDisallowed.clear();
  }

  function onProgress(callback) {
    _listeners.push(callback);
  }

  function emit(event, data) {
    _listeners.forEach((cb) => cb(event, data));
  }

  /**
   * Start crawling from a given URL.
   * Only follows links that are within scope (checked via ScopeManager).
   */
  async function crawl(startUrl, config = {}) {
    configure(config);
    reset();
    _running = true;
    _aborted = false;

    const startOrigin = new URL(startUrl).origin;

    // Fetch robots.txt if configured
    if (_config.respectRobotsTxt) {
      await fetchRobotsTxt(startOrigin);
    }

    _queue.push({ url: normalizeUrl(startUrl), depth: 0, parent: null });

    while (_queue.length > 0 && !_aborted) {
      if (_visited.size >= _config.maxPages) {
        emit("max-pages", { count: _visited.size });
        break;
      }

      const current = _queue.shift();

      if (_visited.has(current.url)) continue;
      if (current.depth > _config.maxDepth) continue;
      if (!ScopeManager.isInScope(current.url)) continue;
      if (isExcluded(current.url)) continue;
      if (isRobotsDisallowed(current.url)) continue;

      _visited.add(current.url);
      emit("visiting", { url: current.url, depth: current.depth, queued: _queue.length });

      try {
        const result = await fetchAndParse(current.url);

        const entry = {
          url: current.url,
          depth: current.depth,
          parent: current.parent,
          statusCode: result.statusCode,
          contentType: result.contentType,
          title: result.title,
          forms: result.forms,
          links: result.links.length,
          params: result.params,
          timestamp: Date.now(),
        };

        _sitemap.push(entry);

        // Store forms
        result.forms.forEach((form) => {
          _forms.push({ ...form, foundOn: current.url });
        });

        // Store parameters
        if (result.params.length > 0) {
          _parameters.set(current.url, new Set(result.params));
        }

        // Queue discovered links
        result.links.forEach((link) => {
          const normalized = normalizeUrl(link);
          if (!_visited.has(normalized) && ScopeManager.isInScope(normalized)) {
            _queue.push({
              url: normalized,
              depth: current.depth + 1,
              parent: current.url,
            });
          }
        });

        // Delay between requests
        if (_config.delayMs > 0 && _queue.length > 0) {
          await sleep(_config.delayMs);
        }
      } catch (err) {
        emit("error", { url: current.url, error: err.message });
      }
    }

    _running = false;
    emit("complete", getResults());
    return getResults();
  }

  async function fetchAndParse(url) {
    const fetchOptions = {
      method: "GET",
      credentials: "include",
      redirect: _config.followRedirects ? "follow" : "manual",
    };

    if (_config.userAgent) {
      fetchOptions.headers = { "User-Agent": _config.userAgent };
    }

    const response = await fetch(url, fetchOptions);
    const contentType = response.headers.get("content-type") || "";
    const result = {
      statusCode: response.status,
      contentType,
      title: "",
      links: [],
      forms: [],
      params: [],
    };

    // Extract URL parameters
    try {
      const urlObj = new URL(url);
      urlObj.searchParams.forEach((_, key) => {
        result.params.push(key);
      });
    } catch (e) {}

    // Only parse HTML content
    if (!contentType.includes("text/html")) {
      return result;
    }

    const html = await response.text();

    // Parse title
    const titleMatch = html.match(/<title[^>]*>([^<]+)<\/title>/i);
    if (titleMatch) result.title = titleMatch[1].trim();

    // Parse links
    const linkPatterns = [
      /href=["']([^"']+)["']/gi,
      /src=["']([^"']+)["']/gi,
      /action=["']([^"']+)["']/gi,
    ];

    const baseUrl = url;
    const foundUrls = new Set();

    linkPatterns.forEach((pattern) => {
      let match;
      while ((match = pattern.exec(html)) !== null) {
        try {
          const resolved = new URL(match[1], baseUrl).href;
          if (!isExcluded(resolved)) {
            foundUrls.add(resolved);
          }
        } catch (e) {}
      }
    });

    // Extract URLs from JavaScript if configured
    if (_config.parseJavaScript) {
      const jsUrlPattern = /["'](\/[a-zA-Z0-9_\-/]+(?:\?[^"']*)?|https?:\/\/[^"']+)["']/g;
      let jsMatch;
      while ((jsMatch = jsUrlPattern.exec(html)) !== null) {
        try {
          const resolved = new URL(jsMatch[1], baseUrl).href;
          if (!isExcluded(resolved)) {
            foundUrls.add(resolved);
          }
        } catch (e) {}
      }
    }

    result.links = [...foundUrls];

    // Parse forms
    const formRegex = /<form[^>]*>([\s\S]*?)<\/form>/gi;
    let formMatch;
    while ((formMatch = formRegex.exec(html)) !== null) {
      const formTag = formMatch[0];
      const formContent = formMatch[1];

      const actionMatch = formTag.match(/action=["']([^"']*)["']/i);
      const methodMatch = formTag.match(/method=["']([^"']*)["']/i);

      const fields = [];
      const inputRegex = /<(?:input|textarea|select)[^>]*>/gi;
      let inputMatch;
      while ((inputMatch = inputRegex.exec(formContent)) !== null) {
        const tag = inputMatch[0];
        const nameMatch = tag.match(/name=["']([^"']*)["']/i);
        const typeMatch = tag.match(/type=["']([^"']*)["']/i);
        const valueMatch = tag.match(/value=["']([^"']*)["']/i);
        if (nameMatch) {
          fields.push({
            name: nameMatch[1],
            type: typeMatch ? typeMatch[1] : "text",
            value: valueMatch ? valueMatch[1] : "",
          });
        }
      }

      let action = "";
      try {
        action = actionMatch ? new URL(actionMatch[1], baseUrl).href : url;
      } catch (e) {
        action = url;
      }

      result.forms.push({
        action,
        method: methodMatch ? methodMatch[1].toUpperCase() : "GET",
        fields,
      });

      // Add form field names to params
      fields.forEach((f) => {
        if (f.name) result.params.push(f.name);
      });
    }

    return result;
  }

  async function fetchRobotsTxt(origin) {
    try {
      const response = await fetch(`${origin}/robots.txt`);
      if (response.ok) {
        const text = await response.text();
        const lines = text.split("\n");
        let applies = false;
        lines.forEach((line) => {
          const trimmed = line.trim().toLowerCase();
          if (trimmed.startsWith("user-agent:")) {
            const agent = trimmed.substring(11).trim();
            applies = agent === "*" || agent.includes("reticle");
          } else if (applies && trimmed.startsWith("disallow:")) {
            const path = line.trim().substring(9).trim();
            if (path) {
              _robotsDisallowed.add(origin + path);
            }
          }
        });
      }
    } catch (e) {
      // Ignore robots.txt errors
    }
  }

  function isRobotsDisallowed(url) {
    for (const disallowed of _robotsDisallowed) {
      if (url.startsWith(disallowed)) return true;
    }
    return false;
  }

  function isExcluded(url) {
    return _config.excludePatterns.some((pattern) => pattern.test(url));
  }

  function normalizeUrl(url) {
    try {
      const u = new URL(url);
      // Remove fragment
      u.hash = "";
      // Sort query parameters for deduplication
      const params = [...u.searchParams.entries()].sort((a, b) => a[0].localeCompare(b[0]));
      u.search = "";
      params.forEach(([k, v]) => u.searchParams.set(k, v));
      return u.href;
    } catch (e) {
      return url;
    }
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function getResults() {
    return {
      pagesVisited: _visited.size,
      sitemap: [..._sitemap],
      forms: [..._forms],
      parameters: Object.fromEntries(
        [..._parameters.entries()].map(([url, params]) => [url, [...params]])
      ),
      queued: _queue.length,
    };
  }

  function getSitemap() {
    return [..._sitemap];
  }

  function getForms() {
    return [..._forms];
  }

  function getDiscoveredParams() {
    const allParams = new Map();
    _parameters.forEach((params, url) => {
      params.forEach((p) => {
        if (!allParams.has(p)) allParams.set(p, []);
        allParams.get(p).push(url);
      });
    });
    return Object.fromEntries(allParams);
  }

  return {
    configure,
    isRunning,
    abort,
    reset,
    crawl,
    onProgress,
    getResults,
    getSitemap,
    getForms,
    getDiscoveredParams,
  };
})();
