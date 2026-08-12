/**
 * Reticle - Keyboard Shortcuts Module
 * Provides global keyboard shortcuts for common operations.
 * Managed via commands API and in-page key listeners.
 */

const Shortcuts = (() => {
  const SHORTCUT_MAP = {
    "Alt+Shift+A": { action: "toggle-arm", description: "Arm/Disarm Reticle" },
    "Alt+Shift+S": { action: "add-scope-current", description: "Add current domain to scope" },
    "Alt+Shift+F": { action: "full-scan", description: "Start full scan on current URL" },
    "Alt+Shift+T": { action: "open-tools", description: "Open Tools Panel" },
    "Alt+Shift+R": { action: "reanalyze", description: "Re-analyze current page" },
    "Alt+Shift+E": { action: "export-findings", description: "Export findings as JSON" },
    "Alt+Shift+X": { action: "abort-scan", description: "Abort running scan" },
    "Alt+Shift+D": { action: "open-findings", description: "Open findings detail panel" },
    "Alt+Shift+P": { action: "toggle-passive", description: "Toggle passive analysis" },
  };

  /**
   * Initialize keyboard listeners for a given context (popup or panel).
   * @param {function} dispatch - Function to call with action name
   */
  function init(dispatch) {
    document.addEventListener("keydown", (e) => {
      const combo = buildCombo(e);
      const shortcut = SHORTCUT_MAP[combo];
      if (shortcut) {
        e.preventDefault();
        e.stopPropagation();
        dispatch(shortcut.action);
      }
    });
  }

  /**
   * Build a combo string from a keyboard event.
   */
  function buildCombo(e) {
    const parts = [];
    if (e.altKey) parts.push("Alt");
    if (e.ctrlKey) parts.push("Ctrl");
    if (e.shiftKey) parts.push("Shift");
    if (e.metaKey) parts.push("Meta");

    // Add the actual key (normalized)
    const key = e.key.length === 1 ? e.key.toUpperCase() : e.key;
    if (!["Alt", "Control", "Shift", "Meta"].includes(e.key)) {
      parts.push(key);
    }

    return parts.join("+");
  }

  /**
   * Get all registered shortcuts for display.
   */
  function getAll() {
    return Object.entries(SHORTCUT_MAP).map(([combo, info]) => ({
      combo,
      action: info.action,
      description: info.description,
    }));
  }

  /**
   * Handle a shortcut action in the background context.
   * Called from the browser commands API listener.
   */
  async function handleAction(action) {
    switch (action) {
      case "toggle-arm":
        return browser.runtime.sendMessage({ type: "set-armed", value: undefined });

      case "add-scope-current": {
        const tabs = await browser.tabs.query({ active: true, currentWindow: true });
        if (tabs[0]) {
          return browser.runtime.sendMessage({ type: "scope-add-current", url: tabs[0].url });
        }
        break;
      }

      case "full-scan": {
        const tabs = await browser.tabs.query({ active: true, currentWindow: true });
        if (tabs[0]) {
          return browser.runtime.sendMessage({ type: "active-run-scan", url: tabs[0].url });
        }
        break;
      }

      case "open-tools":
        return browser.runtime.sendMessage({ type: "open-tools-panel" });

      case "reanalyze": {
        const tabs = await browser.tabs.query({ active: true, currentWindow: true });
        if (tabs[0]) {
          return browser.tabs.sendMessage(tabs[0].id, { type: "reanalyze-page" });
        }
        break;
      }

      case "export-findings":
        return browser.runtime.sendMessage({ type: "findings-export-json" }).then((resp) => {
          return browser.runtime.sendMessage({
            type: "download-data",
            content: resp.data,
            filename: "reticle-findings.json",
            mimeType: "application/json",
          });
        });

      case "abort-scan":
        return browser.runtime.sendMessage({ type: "active-abort" });

      case "open-findings":
        return browser.tabs.create({ url: browser.runtime.getURL("panel/findings.html") });

      case "toggle-passive":
        return browser.runtime.sendMessage({ type: "get-state" }).then((state) => {
          return browser.runtime.sendMessage({ type: "passive-set-enabled", value: !state.passiveEnabled });
        });
    }
  }

  return { init, handleAction, getAll, SHORTCUT_MAP };
})();
