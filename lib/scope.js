/**
 * Reticle - Scope Management Module
 * Controls which domains/paths are in-scope for testing.
 * Everything outside scope is strictly ignored.
 */

const ScopeManager = (() => {
  let _scopeRules = [];
  let _enabled = false;

  /**
   * Scope rule structure:
   * {
   *   id: string,
   *   type: "domain" | "path" | "regex",
   *   value: string,
   *   include: boolean,  // true = whitelist, false = blacklist
   *   created: number
   * }
   */

  function generateId() {
    return Date.now().toString(36) + Math.random().toString(36).substr(2, 5);
  }

  function loadScope() {
    return browser.storage.local.get(["scopeRules", "scopeEnabled"]).then((data) => {
      _scopeRules = data.scopeRules || [];
      _enabled = data.scopeEnabled || false;
      return { rules: _scopeRules, enabled: _enabled };
    });
  }

  function saveScope() {
    return browser.storage.local.set({
      scopeRules: _scopeRules,
      scopeEnabled: _enabled,
    });
  }

  function addRule(type, value, include = true) {
    const rule = {
      id: generateId(),
      type,
      value: value.trim(),
      include,
      created: Date.now(),
    };
    _scopeRules.push(rule);
    saveScope();
    return rule;
  }

  function removeRule(id) {
    _scopeRules = _scopeRules.filter((r) => r.id !== id);
    saveScope();
  }

  function clearRules() {
    _scopeRules = [];
    saveScope();
  }

  function setEnabled(enabled) {
    _enabled = enabled;
    saveScope();
  }

  function isEnabled() {
    return _enabled;
  }

  function getRules() {
    return [..._scopeRules];
  }

  /**
   * Check if a URL is within the defined scope.
   * Logic: If any include rule matches AND no exclude rule matches => in scope.
   * If no include rules exist => nothing is in scope.
   */
  function isInScope(url) {
    if (!_enabled) return false;

    let urlObj;
    try {
      urlObj = new URL(url);
    } catch (e) {
      return false;
    }

    const includeRules = _scopeRules.filter((r) => r.include);
    const excludeRules = _scopeRules.filter((r) => !r.include);

    if (includeRules.length === 0) return false;

    let included = false;

    for (const rule of includeRules) {
      if (matchesRule(urlObj, rule)) {
        included = true;
        break;
      }
    }

    if (!included) return false;

    for (const rule of excludeRules) {
      if (matchesRule(urlObj, rule)) {
        return false;
      }
    }

    return true;
  }

  function matchesRule(urlObj, rule) {
    switch (rule.type) {
      case "domain": {
        const pattern = rule.value.toLowerCase();
        const hostname = urlObj.hostname.toLowerCase();
        // Support wildcard subdomains: *.example.com
        if (pattern.startsWith("*.")) {
          const base = pattern.slice(2);
          return hostname === base || hostname.endsWith("." + base);
        }
        return hostname === pattern;
      }
      case "path": {
        const fullPath = urlObj.origin + urlObj.pathname;
        return fullPath.startsWith(rule.value) || urlObj.href.startsWith(rule.value);
      }
      case "regex": {
        try {
          const re = new RegExp(rule.value);
          return re.test(urlObj.href);
        } catch (e) {
          return false;
        }
      }
      default:
        return false;
    }
  }

  /**
   * Quick helper: add scope for the current tab's domain
   */
  function addCurrentDomain(tabUrl) {
    try {
      const urlObj = new URL(tabUrl);
      return addRule("domain", urlObj.hostname, true);
    } catch (e) {
      return null;
    }
  }

  return {
    loadScope,
    saveScope,
    addRule,
    removeRule,
    clearRules,
    setEnabled,
    isEnabled,
    getRules,
    isInScope,
    addCurrentDomain,
  };
})();
