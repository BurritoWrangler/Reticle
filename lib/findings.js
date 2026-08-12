/**
 * Reticle - Findings Manager
 * Stores, categorizes, and exports security findings.
 */

const FindingsManager = (() => {
  let _findings = [];

  /**
   * Finding structure:
   * {
   *   id: string,
   *   severity: "critical" | "high" | "medium" | "low" | "info",
   *   category: string,
   *   title: string,
   *   description: string,
   *   url: string,
   *   evidence: string,
   *   module: string,
   *   timestamp: number,
   *   status: "open" | "confirmed" | "false_positive" | "resolved"
   * }
   */

  const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  function generateId() {
    return "f-" + Date.now().toString(36) + Math.random().toString(36).substr(2, 5);
  }

  function load() {
    return browser.storage.local.get("findings").then((data) => {
      _findings = data.findings || [];
      return _findings;
    });
  }

  function save() {
    return browser.storage.local.set({ findings: _findings });
  }

  function add(finding) {
    const entry = {
      id: generateId(),
      severity: finding.severity || "info",
      category: finding.category || "General",
      title: finding.title || "Untitled Finding",
      description: finding.description || "",
      url: finding.url || "",
      evidence: finding.evidence || "",
      module: finding.module || "manual",
      confidence: finding.confidence || null,
      timestamp: Date.now(),
      status: "open",
    };

    // Deduplicate: skip if same title+url+category already exists
    const duplicate = _findings.find(
      (f) => f.title === entry.title && f.url === entry.url && f.category === entry.category
    );
    if (duplicate) return duplicate;

    _findings.push(entry);
    save();
    notifyFinding(entry);
    return entry;
  }

  function remove(id) {
    _findings = _findings.filter((f) => f.id !== id);
    save();
  }

  function updateStatus(id, status) {
    const finding = _findings.find((f) => f.id === id);
    if (finding) {
      finding.status = status;
      save();
    }
    return finding;
  }

  function getAll() {
    return [..._findings];
  }

  function getByUrl(url) {
    return _findings.filter((f) => f.url === url);
  }

  function getBySeverity(severity) {
    return _findings.filter((f) => f.severity === severity);
  }

  function getSummary() {
    const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: _findings.length };
    _findings.forEach((f) => {
      if (summary[f.severity] !== undefined) summary[f.severity]++;
    });
    return summary;
  }

  function clear() {
    _findings = [];
    save();
  }

  function exportJSON() {
    return JSON.stringify(
      {
        tool: "Reticle",
        version: "1.0.0",
        exportDate: new Date().toISOString(),
        summary: getSummary(),
        findings: _findings.sort(
          (a, b) => (SEVERITY_ORDER[a.severity] || 4) - (SEVERITY_ORDER[b.severity] || 4)
        ),
      },
      null,
      2
    );
  }

  function exportCSV() {
    const headers = "ID,Severity,Category,Title,URL,Module,Status,Timestamp,Description,Evidence\n";
    const rows = _findings
      .map(
        (f) =>
          `"${f.id}","${f.severity}","${f.category}","${csvEscape(f.title)}","${csvEscape(f.url)}","${f.module}","${f.status}","${new Date(f.timestamp).toISOString()}","${csvEscape(f.description)}","${csvEscape(f.evidence)}"`
      )
      .join("\n");
    return headers + rows;
  }

  function csvEscape(str) {
    if (!str) return "";
    return str.replace(/"/g, '""').replace(/\r?\n/g, " | ");
  }

  function notifyFinding(finding) {
    const severityIcons = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "⚪" };
    browser.notifications.create({
      type: "basic",
      title: `${severityIcons[finding.severity] || "⚪"} Reticle: ${finding.severity.toUpperCase()}`,
      message: `${finding.title}\n${finding.url}`,
    });
  }

  return {
    load,
    save,
    add,
    remove,
    updateStatus,
    getAll,
    getByUrl,
    getBySeverity,
    getSummary,
    clear,
    exportJSON,
    exportCSV,
  };
})();
