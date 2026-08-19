/**
 * Reticle - Payload Encoder/Decoder Utility
 * Built-in tool for URL encode, base64, HTML entities, Unicode, hex, JWT decode.
 * Saves switching to CyberChef during engagements.
 */

const PayloadEncoder = (() => {

  const ENCODERS = {
    "url-encode": (input) => encodeURIComponent(input),
    "url-decode": (input) => { try { return decodeURIComponent(input); } catch(e) { return "Error: " + e.message; } },
    "url-encode-all": (input) => [...input].map((c) => "%" + c.charCodeAt(0).toString(16).padStart(2, "0")).join(""),
    "double-url-encode": (input) => encodeURIComponent(encodeURIComponent(input)),

    "base64-encode": (input) => btoa(unescape(encodeURIComponent(input))),
    "base64-decode": (input) => { try { return decodeURIComponent(escape(atob(input))); } catch(e) { return "Error: " + e.message; } },
    "base64url-encode": (input) => btoa(unescape(encodeURIComponent(input))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
    "base64url-decode": (input) => { try { const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - input.length % 4) % 4); return decodeURIComponent(escape(atob(padded))); } catch(e) { return "Error: " + e.message; } },

    "html-encode": (input) => input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#x27;"),
    "html-decode": (input) => { const el = document.createElement("textarea"); el.innerHTML = input; return el.value; },
    "html-entities-all": (input) => [...input].map((c) => `&#${c.charCodeAt(0)};`).join(""),
    "html-hex-entities": (input) => [...input].map((c) => `&#x${c.charCodeAt(0).toString(16)};`).join(""),

    "hex-encode": (input) => [...input].map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join(""),
    "hex-decode": (input) => { try { return input.match(/.{1,2}/g).map((h) => String.fromCharCode(parseInt(h, 16))).join(""); } catch(e) { return "Error: " + e.message; } },
    "hex-with-prefix": (input) => [...input].map((c) => "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0")).join(""),

    "unicode-encode": (input) => [...input].map((c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")).join(""),
    "unicode-decode": (input) => { try { return input.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16))); } catch(e) { return "Error: " + e.message; } },

    "jwt-decode": (input) => {
      try {
        const parts = input.split(".");
        if (parts.length < 2) return "Error: Not a valid JWT";
        const header = JSON.parse(atob(parts[0].replace(/-/g, "+").replace(/_/g, "/")));
        const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
        return JSON.stringify({ header, payload }, null, 2);
      } catch(e) { return "Error: " + e.message; }
    },

    "json-stringify": (input) => { try { return JSON.stringify(input); } catch(e) { return JSON.stringify(input); } },
    "json-parse": (input) => { try { return JSON.stringify(JSON.parse(input), null, 2); } catch(e) { return "Error: " + e.message; } },

    "md5-placeholder": () => "(MD5 hashing not available in browser - use SHA-256 instead)",
    "sha256": async (input) => {
      const data = new TextEncoder().encode(input);
      const hash = await crypto.subtle.digest("SHA-256", data);
      return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
    },

    "length": (input) => `Length: ${input.length} chars, ${new TextEncoder().encode(input).length} bytes`,

    "reverse": (input) => [...input].reverse().join(""),
    "uppercase": (input) => input.toUpperCase(),
    "lowercase": (input) => input.toLowerCase(),
  };

  /**
   * Encode/decode input using the specified method.
   */
  function transform(input, method) {
    const fn = ENCODERS[method];
    if (!fn) return { error: `Unknown method: ${method}` };
    const result = fn(input);
    if (result instanceof Promise) {
      return result.then((r) => ({ result: r }));
    }
    return { result };
  }

  /**
   * Apply multiple transformations in sequence (chaining).
   */
  function chain(input, methods) {
    let current = input;
    const steps = [];

    for (const method of methods) {
      const fn = ENCODERS[method];
      if (!fn) return { error: `Unknown method: ${method}`, steps };
      current = fn(current);
      if (current instanceof Promise) {
        return { error: "Cannot chain async transforms", steps };
      }
      steps.push({ method, output: current });
    }

    return { result: current, steps };
  }

  /**
   * Auto-detect encoding and attempt to decode.
   */
  function autoDecode(input) {
    const results = [];

    // Try base64
    try {
      const decoded = atob(input.replace(/-/g, "+").replace(/_/g, "/"));
      if (/^[\x20-\x7E\n\r\t]+$/.test(decoded)) {
        results.push({ method: "base64", decoded });
      }
    } catch (e) {}

    // Try URL decode
    try {
      const decoded = decodeURIComponent(input);
      if (decoded !== input) {
        results.push({ method: "url", decoded });
      }
    } catch (e) {}

    // Try hex
    if (/^[0-9a-fA-F]+$/.test(input) && input.length % 2 === 0) {
      try {
        const decoded = input.match(/.{2}/g).map((h) => String.fromCharCode(parseInt(h, 16))).join("");
        if (/^[\x20-\x7E\n\r\t]+$/.test(decoded)) {
          results.push({ method: "hex", decoded });
        }
      } catch (e) {}
    }

    // Try JWT
    if (input.startsWith("eyJ") && input.split(".").length === 3) {
      try {
        const parts = input.split(".");
        const header = JSON.parse(atob(parts[0].replace(/-/g, "+").replace(/_/g, "/")));
        const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
        results.push({ method: "jwt", decoded: JSON.stringify({ header, payload }, null, 2) });
      } catch (e) {}
    }

    // Try HTML entities
    if (input.includes("&") && input.includes(";")) {
      const el = document.createElement("textarea");
      el.innerHTML = input;
      if (el.value !== input) {
        results.push({ method: "html-entities", decoded: el.value });
      }
    }

    // Try unicode escapes
    if (input.includes("\\u")) {
      try {
        const decoded = input.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
        if (decoded !== input) {
          results.push({ method: "unicode", decoded });
        }
      } catch (e) {}
    }

    return results;
  }

  /**
   * Get all available encoder/decoder names.
   */
  function getAvailableMethods() {
    return Object.keys(ENCODERS);
  }

  return { transform, chain, autoDecode, getAvailableMethods, ENCODERS };
})();
