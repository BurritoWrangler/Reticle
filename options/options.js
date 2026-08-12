/**
 * Reticle - Options Page Controller
 */

document.addEventListener("DOMContentLoaded", async () => {
  const defaults = {
    notifications: true,
    autoPassive: true,
    dedupe: true,
    delay: 500,
    timeout: 10000,
    concurrency: 1,
    presets: "[]",
    xssPayloads: "",
    sqliPayloads: "",
  };

  // Load saved settings
  const data = await browser.storage.local.get("settings");
  const settings = { ...defaults, ...(data.settings || {}) };

  // Populate UI
  document.getElementById("opt-notifications").checked = settings.notifications;
  document.getElementById("opt-auto-passive").checked = settings.autoPassive;
  document.getElementById("opt-dedupe").checked = settings.dedupe;
  document.getElementById("opt-delay").value = settings.delay;
  document.getElementById("opt-timeout").value = settings.timeout;
  document.getElementById("opt-concurrency").value = settings.concurrency;
  document.getElementById("opt-presets").value = settings.presets;
  document.getElementById("opt-xss-payloads").value = settings.xssPayloads;
  document.getElementById("opt-sqli-payloads").value = settings.sqliPayloads;

  // Save
  document.getElementById("save-settings").addEventListener("click", async () => {
    const newSettings = {
      notifications: document.getElementById("opt-notifications").checked,
      autoPassive: document.getElementById("opt-auto-passive").checked,
      dedupe: document.getElementById("opt-dedupe").checked,
      delay: parseInt(document.getElementById("opt-delay").value, 10),
      timeout: parseInt(document.getElementById("opt-timeout").value, 10),
      concurrency: parseInt(document.getElementById("opt-concurrency").value, 10),
      presets: document.getElementById("opt-presets").value,
      xssPayloads: document.getElementById("opt-xss-payloads").value,
      sqliPayloads: document.getElementById("opt-sqli-payloads").value,
    };

    await browser.storage.local.set({ settings: newSettings });

    const notice = document.getElementById("saved-notice");
    notice.style.display = "inline";
    setTimeout(() => {
      notice.style.display = "none";
    }, 2000);
  });

  // Export all data
  document.getElementById("export-all").addEventListener("click", async () => {
    const allData = await browser.storage.local.get(null);
    const blob = new Blob([JSON.stringify(allData, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "reticle-backup.json";
    a.click();
    URL.revokeObjectURL(url);
  });

  // Import data
  document.getElementById("import-data").addEventListener("click", () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".json";
    input.addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const text = await file.text();
      try {
        const data = JSON.parse(text);
        await browser.storage.local.set(data);
        alert("Data imported successfully. Reloading...");
        location.reload();
      } catch (err) {
        alert("Invalid JSON file.");
      }
    });
    input.click();
  });

  // Reset
  document.getElementById("reset-all").addEventListener("click", async () => {
    if (confirm("This will delete ALL Reticle data including findings, scope rules, and settings. Continue?")) {
      await browser.storage.local.clear();
      alert("All data cleared. Reloading...");
      location.reload();
    }
  });
});
