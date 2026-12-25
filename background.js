import { analyzeUrl } from "./security/url-analyzer.js";
import { classifyDownloadDanger } from "./security/download-classifier.js";
import { normalizeDomain, chooseRuleId, isNeoXRuleId, buildBlockRule, MAX_BLOCKED_DOMAINS } from "./security/domain-blocklist.js";
import { normalizeDomain, chooseRuleId, isNeoXRuleId, buildBlockRule, MAX_BLOCKED_DOMAINS } from "./security/domain-blocklist.js";

const MAX_EVENTS = 50;

async function ensureDefaults() {
  const current = await chrome.storage.local.get([
    "blockedDomains",
    "securityEvents",
    "unreadDownloadAlerts",
    "neoXSettings"
  ]);

  const defaults = {};
  if (!Array.isArray(current.blockedDomains)) defaults.blockedDomains = [];
  if (!Array.isArray(current.securityEvents)) defaults.securityEvents = [];
  if (!Number.isInteger(current.unreadDownloadAlerts)) defaults.unreadDownloadAlerts = 0;
  if (!current.neoXSettings || typeof current.neoXSettings !== "object") {
    defaults.neoXSettings = { localUrlAnalysis: true, downloadAlerts: true };
  }
  if (Object.keys(defaults).length) await chrome.storage.local.set(defaults);
}

let blocklistQueue = Promise.resolve();

function serializeBlocklist(operation) {
  const next = blocklistQueue.then(operation);
  blocklistQueue = next.catch(() => {});
  return next;
}

async function reconcileBlockedDomains() {
  const stored = await chrome.storage.local.get(["blockedDomains"]);
  const rawEntries = Array.isArray(stored.blockedDomains) ? stored.blockedDomains : [];
  const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
  const rulesById = new Map(existingRules.map((rule) => [rule.id, rule]));
  const usedIds = new Set(existingRules.map((rule) => rule.id));

  const normalizedEntries = [];
  const seenDomains = new Set();
  for (const entry of rawEntries.slice(0, MAX_BLOCKED_DOMAINS)) {
    try {
      const domain = normalizeDomain(entry?.domain);
      if (seenDomains.has(domain)) continue;
      seenDomains.add(domain);

      const priorRule = Number.isInteger(entry?.ruleId) ? rulesById.get(entry.ruleId) : null;
      const priorMatches = Boolean(
        priorRule &&
        priorRule.action?.type === "block" &&
        priorRule.condition?.urlFilter === "||" + domain + "^"
      );

      const ruleId = priorMatches
        ? entry.ruleId
        : chooseRuleId(domain, usedIds);

      usedIds.add(ruleId);
      normalizedEntries.push({
        domain,
        ruleId,
        addedAt: typeof entry?.addedAt === "string" ? entry.addedAt : new Date().toISOString()
      });
    } catch (error) {
      console.warn("NeoX skipped an invalid stored blocklist entry:", error);
    }
  }

  const desiredRuleIds = new Set(normalizedEntries.map((entry) => entry.ruleId));
  const managedRules = existingRules.filter((rule) => isNeoXRuleId(rule.id));
  const removeRuleIds = managedRules
    .filter((rule) => !desiredRuleIds.has(rule.id))
    .map((rule) => rule.id);

  const addRules = normalizedEntries
    .filter((entry) => {
      const rule = rulesById.get(entry.ruleId);
      return !rule ||
        rule.action?.type !== "block" ||
        rule.condition?.urlFilter !== "||" + entry.domain + "^";
    })
    .map((entry) => buildBlockRule(entry.domain, entry.ruleId));

  const oldManagedRules = managedRules;
  const oldEntries = rawEntries;
  let rulesChanged = false;

  if (removeRuleIds.length || addRules.length) {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules
    });
    rulesChanged = true;
  }

  try {
    const entriesChanged = JSON.stringify(oldEntries) !== JSON.stringify(normalizedEntries);
    if (entriesChanged) {
      await chrome.storage.local.set({ blockedDomains: normalizedEntries });
    }
  } catch (error) {
    if (rulesChanged) {
      try {
        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: addRules.map((rule) => rule.id),
          addRules: oldManagedRules
        });
      } catch (rollbackError) {
        console.error("NeoX blocklist reconciliation rollback failed:", rollbackError);
      }
    }
    throw error;
  }

  return normalizedEntries;
}

async function appendEvent(event) {
  const stored = await chrome.storage.local.get(["securityEvents"]);
  const events = Array.isArray(stored.securityEvents) ? stored.securityEvents : [];
  events.unshift({
    id: Date.now() + "-" + Math.random().toString(16).slice(2, 8),
    timestamp: new Date().toISOString(),
    ...event
  });
  await chrome.storage.local.set({ securityEvents: events.slice(0, MAX_EVENTS) });
}

async function updateDangerBadge(count) {
  await chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
  await chrome.action.setBadgeText({ text: count > 0 ? "!" : "" });
}

let blocklistQueue = Promise.resolve();

function serializeBlocklist(operation) {
  const next = blocklistQueue.then(operation);
  blocklistQueue = next.catch(() => {});
  return next;
}

async function reconcileBlockedDomains() {
  const stored = await chrome.storage.local.get(["blockedDomains"]);
  const rawEntries = Array.isArray(stored.blockedDomains) ? stored.blockedDomains : [];
  const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
  const rulesById = new Map(existingRules.map((rule) => [rule.id, rule]));
  const usedIds = new Set(existingRules.map((rule) => rule.id));

  const normalizedEntries = [];
  const seenDomains = new Set();
  for (const entry of rawEntries.slice(0, MAX_BLOCKED_DOMAINS)) {
    try {
      const domain = normalizeDomain(entry?.domain);
      if (seenDomains.has(domain)) continue;
      seenDomains.add(domain);

      const priorRule = Number.isInteger(entry?.ruleId) ? rulesById.get(entry.ruleId) : null;
      const priorMatches = Boolean(
        priorRule &&
        priorRule.action?.type === "block" &&
        priorRule.condition?.urlFilter === "||" + domain + "^"
      );

      const ruleId = priorMatches
        ? entry.ruleId
        : chooseRuleId(domain, usedIds);
      usedIds.add(ruleId);

      normalizedEntries.push({
        domain,
        ruleId,
        addedAt: typeof entry?.addedAt === "string" ? entry.addedAt : new Date().toISOString()
      });
    } catch (error) {
      console.warn("NeoX skipped an invalid stored blocklist entry:", error);
    }
  }

  const desiredRuleIds = new Set(normalizedEntries.map((entry) => entry.ruleId));
  const managedRules = existingRules.filter((rule) => isNeoXRuleId(rule.id));
  const removeRuleIds = managedRules
    .filter((rule) => !desiredRuleIds.has(rule.id))
    .map((rule) => rule.id);

  const addRules = normalizedEntries
    .filter((entry) => {
      const rule = rulesById.get(entry.ruleId);
      return !rule ||
        rule.action?.type !== "block" ||
        rule.condition?.urlFilter !== "||" + entry.domain + "^";
    })
    .map((entry) => buildBlockRule(entry.domain, entry.ruleId));

  const removedManagedRules = managedRules.filter((rule) => removeRuleIds.includes(rule.id));
  let rulesChanged = false;

  if (removeRuleIds.length || addRules.length) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
    rulesChanged = true;
  }

  try {
    if (JSON.stringify(rawEntries) !== JSON.stringify(normalizedEntries)) {
      await chrome.storage.local.set({ blockedDomains: normalizedEntries });
    }
  } catch (error) {
    if (rulesChanged) {
      try {
        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: addRules.map((rule) => rule.id),
          addRules: removedManagedRules
        });
      } catch (rollbackError) {
        console.error("NeoX blocklist reconciliation rollback failed:", rollbackError);
      }
    }
    throw error;
  }

  return normalizedEntries;
}

async function addBlockedDomain(input) {
  return serializeBlocklist(async () => {
    const domain = normalizeDomain(input);
    const stored = await chrome.storage.local.get(["blockedDomains"]);
    const blockedDomains = Array.isArray(stored.blockedDomains) ? stored.blockedDomains : [];
    if (blockedDomains.some((entry) => entry.domain === domain)) {
      return { ok: true, message: domain + " is already blocked.", blockedDomains };
    }
    if (blockedDomains.length >= MAX_BLOCKED_DOMAINS) {
      throw new Error("NeoX has reached its blocklist limit of " + MAX_BLOCKED_DOMAINS + " domains.");
    }

    const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
    const ruleId = chooseRuleId(domain, new Set(existingRules.map((rule) => rule.id)));
    await chrome.declarativeNetRequest.updateDynamicRules({
      addRules: [buildBlockRule(domain, ruleId)]
    });

    const updated = [
      ...blockedDomains,
      { domain, ruleId, addedAt: new Date().toISOString() }
    ];
    try {
      await chrome.storage.local.set({ blockedDomains: updated });
    } catch (error) {
      try {
        await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [ruleId] });
      } catch (rollbackError) {
        console.error("NeoX could not roll back a new block rule:", rollbackError);
      }
      throw error;
    }

    try {
      await appendEvent({
        category: "domain-blocked",
        severity: "info",
        domain,
        message: "User added " + domain + " to the local blocklist."
      });
    } catch (error) {
      console.warn("NeoX blocked the domain but could not append the event:", error);
    }
    return { ok: true, message: domain + " is now blocked by NeoX.", blockedDomains: updated };
  });
}

async function removeBlockedDomain(input) {
  return serializeBlocklist(async () => {
    const domain = normalizeDomain(input);
    const stored = await chrome.storage.local.get(["blockedDomains"]);
    const blockedDomains = Array.isArray(stored.blockedDomains) ? stored.blockedDomains : [];
    const entry = blockedDomains.find((item) => item.domain === domain);
    if (!entry) {
      return { ok: true, message: domain + " was not in the NeoX blocklist.", blockedDomains };
    }

    const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
    const previousRule = existingRules.find((rule) => rule.id === entry.ruleId);
    if (previousRule) {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [entry.ruleId] });
    }

    const updated = blockedDomains.filter((item) => item.domain !== domain);
    try {
      await chrome.storage.local.set({ blockedDomains: updated });
    } catch (error) {
      if (previousRule) {
        try {
          await chrome.declarativeNetRequest.updateDynamicRules({ addRules: [previousRule] });
        } catch (rollbackError) {
          console.error("NeoX could not restore a removed block rule:", rollbackError);
        }
      }
      throw error;
    }

    try {
      await appendEvent({
        category: "domain-unblocked",
        severity: "info",
        domain,
        message: "User removed " + domain + " from the local blocklist."
      });
    } catch (error) {
      console.warn("NeoX unblocked the domain but could not append the event:", error);
    }
    return { ok: true, message: domain + " was removed from the NeoX blocklist.", blockedDomains: updated };
  });
}

async function handleDangerousDownload(downloadId, danger, createdItem = null) {
  let origin = "Unknown source";
  let extension = "unknown";
  try {
    let item = createdItem;
    if (!item) {
      const matches = await chrome.downloads.search({ id: downloadId });
      item = matches[0];
    }
    if (item) {
      const source = item.finalUrl || item.url;
      if (source) origin = new URL(source).origin;
      const filename = (item.filename || "").split(/[\\/]/).pop() || "";
      const parts = filename.split(".");
      if (parts.length > 1) extension = parts.pop().slice(0, 12).toLowerCase();
    }
  } catch {
    // Metadata failures must never be interpreted as a clean scan.
  }

  const stored = await chrome.storage.local.get(["securityEvents", "unreadDownloadAlerts"]);
  const events = Array.isArray(stored.securityEvents) ? stored.securityEvents : [];
  const existingIndex = events.findIndex((event) =>
    event.category === "browser-download-warning" && event.downloadId === downloadId
  );
  const existingEvent = existingIndex >= 0 ? events[existingIndex] : null;

  const resolvedStates = new Set(["safe", "deepScannedSafe"]);
  if (resolvedStates.has(danger)) {
    if (!existingEvent) return;
    events[existingIndex] = {
      ...existingEvent,
      currentDangerState: danger,
      classification: "cleared",
      severity: "info",
      title: "Chrome reports the download as safe after review",
      message: "Chrome's latest download state is " + danger + ". This is Chrome's result, not an independent NeoX file scan.",
      updatedAt: new Date().toISOString()
    };
    await chrome.storage.local.set({ securityEvents: events.slice(0, MAX_EVENTS) });
    return;
  }

  const classification = classifyDownloadDanger(danger);
  if (!classification) return;

  const event = {
    id: existingEvent?.id || (Date.now() + "-" + Math.random().toString(16).slice(2, 8)),
    timestamp: existingEvent?.timestamp || new Date().toISOString(),
    updatedAt: existingEvent ? new Date().toISOString() : null,
    category: "browser-download-warning",
    severity: classification.severity,
    classification: classification.level,
    title: classification.title,
    message: classification.message,
    downloadId,
    danger,
    currentDangerState: danger,
    origin,
    fileExtension: extension,
    source: "chrome-downloads-danger-state",
    neoXFileScanPerformed: false
  };

  if (existingIndex >= 0) {
    events[existingIndex] = event;
  } else {
    events.unshift(event);
  }

  const unread = Number.isInteger(stored.unreadDownloadAlerts) ? stored.unreadDownloadAlerts : 0;
  const nextUnread = existingEvent ? unread : Math.min(unread + 1, 99);
  await chrome.storage.local.set({
    securityEvents: events.slice(0, MAX_EVENTS),
    unreadDownloadAlerts: nextUnread
  });
  await updateDangerBadge(nextUnread);
}

let downloadProcessingQueue = Promise.resolve();

function enqueueDownloadEvent(downloadId, danger, item = null) {
  downloadProcessingQueue = downloadProcessingQueue
    .then(() => handleDangerousDownload(downloadId, danger, item))
    .catch((error) => {
      console.error("NeoX could not process a download danger state:", error);
    });
}

chrome.runtime.onInstalled.addListener(() => {
  void ensureDefaults()
    .then(reconcileBlockedDomains)
    .catch((error) => console.error("NeoX installation reconciliation failed:", error));
});

chrome.runtime.onStartup.addListener(() => {
  void ensureDefaults()
    .then(reconcileBlockedDomains)
    .catch((error) => console.error("NeoX startup reconciliation failed:", error));
});

chrome.downloads.onCreated.addListener((item) => {
  if (item && typeof item.danger === "string") {
    enqueueDownloadEvent(item.id, item.danger, item);
  }
});

chrome.downloads.onChanged.addListener((delta) => {
  if (delta.danger && typeof delta.danger.current === "string") {
    enqueueDownloadEvent(delta.id, delta.danger.current);
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith("chrome-extension://" + chrome.runtime.id + "/")) {
    sendResponse({ ok: false, error: "This operation is only available to NeoX extension pages." });
    return false;
  }

  (async () => {
    switch (message?.type) {
      case "NEOX_GET_STATE": {
        await ensureDefaults();
        await reconcileBlockedDomains();
        const stored = await chrome.storage.local.get([
          "blockedDomains",
          "securityEvents",
          "unreadDownloadAlerts",
          "neoXSettings"
        ]);
        return {
          ok: true,
          blockedDomains: reconciledDomains,
          securityEvents: stored.securityEvents,
          unreadDownloadAlerts: stored.unreadDownloadAlerts,
          settings: stored.neoXSettings,
          capabilities: {
            localUrlAnalysis: true,
            userManagedDomainBlocking: true,
            chromeDownloadDangerSignals: true,
            liveThreatReputation: false,
            fileContentScanning: false,
            windowsCompanion: false
          }
        };
      }
      case "NEOX_ANALYZE_URL":
        return { ok: true, analysis: analyzeUrl(message.url) };
      case "NEOX_BLOCK_DOMAIN":
        return await addBlockedDomain(message.domain);
      case "NEOX_UNBLOCK_DOMAIN":
        return await removeBlockedDomain(message.domain);
      case "NEOX_MARK_DOWNLOAD_ALERTS_READ":
        await chrome.storage.local.set({ unreadDownloadAlerts: 0 });
        await updateDangerBadge(0);
        return { ok: true };
      case "NEOX_CLEAR_EVENTS":
        await chrome.storage.local.set({ securityEvents: [] });
        return { ok: true };
      default:
        return { ok: false, error: "Unknown NeoX message type." };
    }
  })().then(sendResponse).catch((error) => {
    sendResponse({
      ok: false,
      error: error instanceof Error ? error.message : "NeoX encountered an unexpected error."
    });
  });

  return true;
});
