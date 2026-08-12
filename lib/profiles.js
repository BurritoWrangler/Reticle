/**
 * Reticle - Engagement Profiles Module
 * Save/load complete engagement configurations:
 * scope rules, module toggles, custom payloads, findings.
 * Enables quick switching between assessments.
 */

const Profiles = (() => {
  const STORAGE_KEY = "profiles";

  /**
   * Profile structure:
   * {
   *   id: string,
   *   name: string,
   *   description: string,
   *   created: number,
   *   modified: number,
   *   config: {
   *     scopeRules: [],
   *     scopeEnabled: boolean,
   *     passiveEnabled: boolean,
   *     activeEnabled: boolean,
   *     websocketEnabled: boolean,
   *     sessionWatching: boolean,
   *     settings: {},
   *   },
   *   findings: [],
   *   notes: string,
   * }
   */

  function generateId() {
    return "prof-" + Date.now().toString(36) + Math.random().toString(36).substr(2, 6);
  }

  /**
   * Get all saved profiles.
   */
  async function getAll() {
    const data = await browser.storage.local.get(STORAGE_KEY);
    return data[STORAGE_KEY] || [];
  }

  /**
   * Get a single profile by ID.
   */
  async function getById(id) {
    const profiles = await getAll();
    return profiles.find((p) => p.id === id) || null;
  }

  /**
   * Save profiles array to storage.
   */
  async function saveAll(profiles) {
    await browser.storage.local.set({ [STORAGE_KEY]: profiles });
  }

  /**
   * Capture current state as a new profile.
   */
  async function capture(name, description = "") {
    const scopeData = await browser.storage.local.get(["scopeRules", "scopeEnabled"]);
    const settingsData = await browser.storage.local.get("settings");
    const findingsData = await browser.storage.local.get("findings");

    const profile = {
      id: generateId(),
      name,
      description,
      created: Date.now(),
      modified: Date.now(),
      config: {
        scopeRules: scopeData.scopeRules || [],
        scopeEnabled: scopeData.scopeEnabled || false,
        passiveEnabled: PassiveRecon.isEnabled(),
        activeEnabled: ActiveTesting.isEnabled(),
        websocketEnabled: WebSocketInspector.isEnabled(),
        sessionWatching: SessionAnalyzer.isWatching(),
        settings: settingsData.settings || {},
      },
      findings: findingsData.findings || [],
      notes: "",
    };

    const profiles = await getAll();
    profiles.push(profile);
    await saveAll(profiles);

    return profile;
  }

  /**
   * Load a profile, restoring all configuration.
   * @param {string} id - Profile ID
   * @param {object} options - { restoreFindings, restoreSettings, restoreScope }
   */
  async function load(id, options = {}) {
    const profile = await getById(id);
    if (!profile) return { error: "Profile not found" };

    const restoreScope = options.restoreScope !== false;
    const restoreSettings = options.restoreSettings !== false;
    const restoreFindings = options.restoreFindings === true; // Default false - don't overwrite current findings

    // Restore scope
    if (restoreScope) {
      await browser.storage.local.set({
        scopeRules: profile.config.scopeRules,
        scopeEnabled: profile.config.scopeEnabled,
      });
      await ScopeManager.loadScope();
    }

    // Restore module states
    PassiveRecon.setEnabled(profile.config.passiveEnabled);
    ActiveTesting.setEnabled(profile.config.activeEnabled);
    WebSocketInspector.setEnabled(profile.config.websocketEnabled);

    if (profile.config.sessionWatching) {
      SessionAnalyzer.startWatching();
    } else {
      SessionAnalyzer.stopWatching();
    }

    // Restore settings
    if (restoreSettings && profile.config.settings) {
      await browser.storage.local.set({ settings: profile.config.settings });
    }

    // Restore findings
    if (restoreFindings) {
      await browser.storage.local.set({ findings: profile.findings });
      await FindingsManager.load();
    }

    return { success: true, profile };
  }

  /**
   * Update an existing profile with current state.
   */
  async function update(id) {
    const profiles = await getAll();
    const idx = profiles.findIndex((p) => p.id === id);
    if (idx === -1) return { error: "Profile not found" };

    const scopeData = await browser.storage.local.get(["scopeRules", "scopeEnabled"]);
    const settingsData = await browser.storage.local.get("settings");
    const findingsData = await browser.storage.local.get("findings");

    profiles[idx].modified = Date.now();
    profiles[idx].config = {
      scopeRules: scopeData.scopeRules || [],
      scopeEnabled: scopeData.scopeEnabled || false,
      passiveEnabled: PassiveRecon.isEnabled(),
      activeEnabled: ActiveTesting.isEnabled(),
      websocketEnabled: WebSocketInspector.isEnabled(),
      sessionWatching: SessionAnalyzer.isWatching(),
      settings: settingsData.settings || {},
    };
    profiles[idx].findings = findingsData.findings || [];

    await saveAll(profiles);
    return { success: true, profile: profiles[idx] };
  }

  /**
   * Update profile metadata (name, description, notes).
   */
  async function updateMeta(id, meta) {
    const profiles = await getAll();
    const profile = profiles.find((p) => p.id === id);
    if (!profile) return { error: "Profile not found" };

    if (meta.name !== undefined) profile.name = meta.name;
    if (meta.description !== undefined) profile.description = meta.description;
    if (meta.notes !== undefined) profile.notes = meta.notes;
    profile.modified = Date.now();

    await saveAll(profiles);
    return { success: true, profile };
  }

  /**
   * Delete a profile.
   */
  async function remove(id) {
    let profiles = await getAll();
    profiles = profiles.filter((p) => p.id !== id);
    await saveAll(profiles);
    return { success: true };
  }

  /**
   * Duplicate a profile.
   */
  async function duplicate(id) {
    const profile = await getById(id);
    if (!profile) return { error: "Profile not found" };

    const newProfile = {
      ...JSON.parse(JSON.stringify(profile)),
      id: generateId(),
      name: `${profile.name} (copy)`,
      created: Date.now(),
      modified: Date.now(),
    };

    const profiles = await getAll();
    profiles.push(newProfile);
    await saveAll(profiles);

    return { success: true, profile: newProfile };
  }

  /**
   * Export a profile as JSON for sharing.
   */
  async function exportProfile(id) {
    const profile = await getById(id);
    if (!profile) return null;

    return JSON.stringify({
      reticle_profile: true,
      version: "1.0.0",
      exported: new Date().toISOString(),
      profile,
    }, null, 2);
  }

  /**
   * Import a profile from JSON.
   */
  async function importProfile(jsonString) {
    try {
      const data = JSON.parse(jsonString);
      if (!data.reticle_profile || !data.profile) {
        return { error: "Invalid profile format" };
      }

      const profile = data.profile;
      profile.id = generateId(); // Generate new ID to avoid conflicts
      profile.created = Date.now();
      profile.modified = Date.now();

      const profiles = await getAll();
      profiles.push(profile);
      await saveAll(profiles);

      return { success: true, profile };
    } catch (e) {
      return { error: `Parse error: ${e.message}` };
    }
  }

  /**
   * Export all profiles.
   */
  async function exportAll() {
    const profiles = await getAll();
    return JSON.stringify({
      reticle_profiles: true,
      version: "1.0.0",
      exported: new Date().toISOString(),
      count: profiles.length,
      profiles,
    }, null, 2);
  }

  return {
    getAll,
    getById,
    capture,
    load,
    update,
    updateMeta,
    remove,
    duplicate,
    exportProfile,
    importProfile,
    exportAll,
  };
})();
