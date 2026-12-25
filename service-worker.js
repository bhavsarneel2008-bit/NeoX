importScripts("security-core.js");

const CORE = self.NeoXCore;
const STORAGE_KEYS = ["siteReports", "downloadEvents", "blockedDomains", "securitySettings"];
const MAX_REPORTS = 75;
const MAX_DOWNLOADS = 100;
const DNR_RULE_BASE = 1000;
const MAX_USER_BLOCKS = 100;

chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.local.get(STORAGE_KEYS);
  await chrome.storage.local.set({
    siteReports: Array.isArray(current.siteReports) ? current.siteReports : [],
    downloadEvents: Array.isArray(current.downloadEvents) ? current.downloadEvents : [],
    blockedDomains: Array.isArray(current.blockedDomains) ? current.blockedDomains : [],
    securitySettings: current.securitySettings || {
      localAnalysis: true,
      storeEvidenceLocally: true,
      cloudReputation: false
    }
  });
});

function safeOrigin(rawUrl) {
  try {
    const url = new URL(rawUrl);
    if (url.protocol !== "http:" && url.protocol !== "https:") return "restricted page";
    return url.origin;
  } catch (_) {
    return "unknown origin";
  }
}

function validReport(message, sender) {
  if (!sender || !sender.tab || !Number.isInteger(sender.tab.id)) return false;
  if (!Array.isArray(message.findings) || message.findings.length > 40) return false;
  try {
    const reported = new URL(message.url);
    const senderUrl = new URL(sender.url);
    if (reported.origin !== senderUrl.origin) return false;
    if (reported.protocol !== "http:" && reported.protocol !== "https:") return false;
  } catch (_) {
    return false;
  }
  return true;
}

async function saveSiteReport(message, sender) {
  if (!validReport(message, sender)) return;
  const url = new URL(message.url);
  const findings = message.findings.map(item => ({
    category: String(item.category || "unknown").slice(0, 50),
    title: String(item.title || "Security finding").slice(0, 100),
    severity: String(item.severity || "informational").slice(0, 20),
    score: Math.max(0, Math.min(100, Number(item.score) || 0)),
    confidence: Math.max(0, Math.min(1, Number(item.confidence) || 0)),
    evidence: String(item.evidence || "").slice(0, 240),
    recommendation: String(item.recommendation || "").slice(0, 240)
  }));
  const current = await chrome.storage.local.get("siteReports");
  const reports = Array.isArray(current.siteReports) ? current.siteReports : [];
  const next = [{
    id: String(sender.tab.id) + "-" + Date.now(),
    timestamp: new Date().toISOString(),
    origin: url.origin,
    pageTitle: String(message.title || "").slice(0, 120),
    findings
  }, ...reports].slice(0, MAX_REPORTS);
  await chrome.storage.local.set({ siteReports: next });
}

async function updateBlockedDomains(nextDomains) {
  const unique = [...new Set(nextDomains)].slice(0, MAX_USER_BLOCKS);
  const rules = unique.map((domain, index) => ({
    id: DNR_RULE_BASE + index,
    priority: 1,
    action: { type: "block" },
    condition: {
      urlFilter: "||" + domain + "^",
      resourceTypes: ["main_frame", "sub_frame"]
    }
  }));
  const removeRuleIds = Array.from({ length: MAX_USER_BLOCKS }, (_, index) => DNR_RULE_BASE + index);
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: rules });
  await chrome.storage.local.set({ blockedDomains: unique });
  return unique;
}

async function saveDownload(item) {
  const filename = String(item.filename || "");
  const extension = filename.includes(".") ? filename.split(".").pop().toLowerCase().slice(0, 12) : "";
  const findings = CORE.analyzeDownload(filename, item.danger);
  let sourceHost = "unknown source";
  try {
    sourceHost = new URL(item.finalUrl || item.url).hostname;
  } catch (_) {}
  const record = {
    id: item.id,
    timestamp: new Date(item.startTime || Date.now()).toISOString(),
    filename: filename.split(/[\\/]/).pop().slice(0, 100),
    extension,
    sourceHost,
    state: item.state || "in_progress",
    danger: String(item.danger || "not-classified"),
    findings
  };
  const current = await chrome.storage.local.get("downloadEvents");
  const entries = Array.isArray(current.downloadEvents) ? current.downloadEvents : [];
  const index = entries.findIndex(entry => entry.id === item.id);
  if (index >= 0) entries[index] = { ...entries[index], ...record };
  else entries.unshift(record);
  await chrome.storage.local.set({ downloadEvents: entries.slice(0, MAX_DOWNLOADS) });
}

chrome.downloads.onCreated.addListener(item => {
  saveDownload(item).catch(error => console.warn("NeoX download record failed:", error));
});

chrome.downloads.onChanged.addListener(async delta => {
  if (!delta || !Number.isInteger(delta.id)) return;
  const current = await chrome.storage.local.get("downloadEvents");
  const entries = Array.isArray(current.downloadEvents) ? current.downloadEvents : [];
  const index = entries.findIndex(entry => entry.id === delta.id);
  if (index < 0) return;
  const entry = { ...entries[index] };
  if (delta.state && delta.state.current) entry.state = delta.state.current;
  if (delta.danger && delta.danger.current) entry.danger = delta.danger.current;
  entries[index] = entry;
  await chrome.storage.local.set({ downloadEvents: entries });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      switch (message && message.type) {
        case "NEOX_REPORT":
          await saveSiteReport(message, sender);
          sendResponse({ ok: true });
          break;
        case "NEOX_BLOCK_DOMAIN": {
          const domain = CORE.normalizeDomain(message.domain);
          if (!domain) throw new Error("Enter a valid hostname, such as example.com.");
          const current = await chrome.storage.local.get("blockedDomains");
          const blocked = Array.isArray(current.blockedDomains) ? current.blockedDomains : [];
          if (!blocked.includes(domain)) {
            if (blocked.length >= MAX_USER_BLOCKS) throw new Error("The NeoX blocklist is full (100 domains). Remove a rule before adding another.");
            blocked.push(domain);
          }
          await updateBlockedDomains(blocked);
          sendResponse({ ok: true, domain });
          break;
        }
        case "NEOX_UNBLOCK_DOMAIN": {
          const domain = CORE.normalizeDomain(message.domain);
          if (!domain) throw new Error("Invalid hostname.");
          const current = await chrome.storage.local.get("blockedDomains");
          const blocked = (Array.isArray(current.blockedDomains) ? current.blockedDomains : []).filter(item => item !== domain);
          await updateBlockedDomains(blocked);
          sendResponse({ ok: true, domain });
          break;
        }
        case "NEOX_GET_DATA": {
          const data = await chrome.storage.local.get(STORAGE_KEYS);
          sendResponse({ ok: true, data });
          break;
        }
        case "NEOX_OPEN_DASHBOARD":
          await chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
          sendResponse({ ok: true });
          break;
        case "NEOX_CLEAR_HISTORY":
          await chrome.storage.local.set({ siteReports: [], downloadEvents: [] });
          sendResponse({ ok: true });
          break;
        default:
          sendResponse({ ok: false, error: "Unsupported NeoX request." });
      }
    } catch (error) {
      sendResponse({ ok: false, error: String(error && error.message ? error.message : error) });
    }
  })();
  return true;
});