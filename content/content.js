/**
 * Reticle - Content Script
 * Runs in page context to extract DOM information for passive analysis.
 * Does NOT modify the page or inject anything visible.
 */

(() => {
  // Avoid re-injection
  if (window.__reticle_injected) return;
  window.__reticle_injected = true;

  /**
   * Extract all forms and their fields from the page.
   */
  function extractForms() {
    const forms = [];
    document.querySelectorAll("form").forEach((form) => {
      const fields = [];
      form.querySelectorAll("input, select, textarea").forEach((el) => {
        fields.push({
          tag: el.tagName.toLowerCase(),
          type: el.type || "",
          name: el.name || "",
          id: el.id || "",
          value: el.type === "hidden" ? el.value : "",
          autocomplete: el.autocomplete || "",
        });
      });
      forms.push({
        action: form.action || "",
        method: form.method || "get",
        id: form.id || "",
        fields,
      });
    });
    return forms;
  }

  /**
   * Extract all links from the page.
   */
  function extractLinks() {
    const links = new Set();
    document.querySelectorAll("a[href]").forEach((a) => {
      try {
        const href = new URL(a.href, window.location.href).href;
        links.add(href);
      } catch (e) {
        // Skip malformed URLs
      }
    });
    return [...links];
  }

  /**
   * Extract HTML comments that might contain sensitive information.
   */
  function extractComments() {
    const comments = [];
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT, null);
    while (walker.nextNode()) {
      const text = walker.currentNode.textContent.trim();
      if (text.length > 2) {
        comments.push(text);
      }
    }
    return comments;
  }

  /**
   * Detect embedded scripts and external script sources.
   */
  function extractScripts() {
    const scripts = { inline: 0, external: [] };
    document.querySelectorAll("script").forEach((s) => {
      if (s.src) {
        scripts.external.push(s.src);
      } else {
        scripts.inline++;
      }
    });
    return scripts;
  }

  /**
   * Look for meta tags that might reveal technology info.
   */
  function extractMeta() {
    const meta = {};
    document.querySelectorAll("meta").forEach((m) => {
      const name = m.name || m.httpEquiv || m.getAttribute("property") || "";
      if (name) {
        meta[name] = m.content || "";
      }
    });
    return meta;
  }

  /**
   * Detect potential input fields that could be tested.
   */
  function extractInputVectors() {
    const vectors = [];

    // URL parameters
    const params = new URL(window.location.href).searchParams;
    params.forEach((value, key) => {
      vectors.push({ type: "url-param", name: key, value, location: window.location.href });
    });

    // Form inputs
    document.querySelectorAll("input[name], textarea[name]").forEach((el) => {
      if (el.type !== "submit" && el.type !== "button" && el.type !== "hidden") {
        vectors.push({
          type: "form-input",
          name: el.name,
          inputType: el.type,
          formAction: el.form ? el.form.action : "",
        });
      }
    });

    return vectors;
  }

  /**
   * Perform the page analysis and send results to background.
   */
  function analyze() {
    const data = {
      url: window.location.href,
      title: document.title,
      forms: extractForms(),
      links: extractLinks(),
      comments: extractComments(),
      scripts: extractScripts(),
      meta: extractMeta(),
      inputVectors: extractInputVectors(),
      timestamp: Date.now(),
    };

    browser.runtime.sendMessage({ type: "page-analysis", data });
  }

  // Run analysis after page is fully loaded
  if (document.readyState === "complete") {
    analyze();
  } else {
    window.addEventListener("load", analyze);
  }

  // Listen for manual re-analysis requests from popup
  browser.runtime.onMessage.addListener((msg) => {
    if (msg.type === "reanalyze-page") {
      analyze();
      return Promise.resolve({ success: true });
    }
    if (msg.type === "get-page-data") {
      return Promise.resolve({
        url: window.location.href,
        forms: extractForms(),
        links: extractLinks(),
        inputVectors: extractInputVectors(),
      });
    }
    if (msg.type === "check-dom-xss") {
      // Check if a marker string appears anywhere in the rendered DOM
      const marker = msg.marker;
      const bodyText = document.body ? document.body.innerHTML : "";
      const found = bodyText.includes(marker);
      let context = null;

      if (found) {
        // Determine where in the DOM the marker ended up
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        while (walker.nextNode()) {
          if (walker.currentNode.textContent.includes(marker)) {
            const parent = walker.currentNode.parentElement;
            context = `Text node inside <${parent ? parent.tagName.toLowerCase() : "unknown"}>`;
            break;
          }
        }
        if (!context) {
          // Might be in an attribute
          const all = document.body.querySelectorAll("*");
          for (const el of all) {
            for (const attr of el.attributes) {
              if (attr.value.includes(marker)) {
                context = `Attribute "${attr.name}" of <${el.tagName.toLowerCase()}>`;
                break;
              }
            }
            if (context) break;
          }
        }
        if (!context) context = "innerHTML (exact location unclear)";
      }

      return Promise.resolve({ found, context });
    }
  });
})();
