import test from "node:test";
import assert from "node:assert/strict";

const extensionId = "abcdefghijklmnopabcdefghijklmnop";
const state = {};
let dynamicRules = [];
const listeners = {
  message: null,
  installed: null,
  startup: null,
  downloadCreated: null,
  downloadChanged: null,
  navigationBefore: null,
  navigationCommitted: null,
  navigationError: null,
  tabRemoved: null
};
const badge = { text: "", color: null };

globalThis.chrome = {
  runtime: {
    id: extensionId,
    onMessage: { addListener(fn) { listeners.message = fn; } },
    onInstalled: { addListener(fn) { listeners.installed = fn; } },
    onStartup: { addListener(fn) { listeners.startup = fn; } }
  },
  storage: {
    local: {
      async get(keys) {
        const result = {};
        for (const key of keys) {
          if (Object.hasOwn(state, key)) result[key] = structuredClone(state[key]);
        }
        return result;
      },
      async set(values) {
        Object.assign(state, structuredClone(values));
      }
    }
  },
  declarativeNetRequest: {
    async getDynamicRules() { return structuredClone(dynamicRules); },
    async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
      const remove = new Set(removeRuleIds);
      const remaining = dynamicRules.filter((rule) => !remove.has(rule.id));
      const ids = new Set(remaining.map((rule) => rule.id));
      for (const rule of addRules) {
        if (ids.has(rule.id)) throw new Error("duplicate dynamic rule ID");
        ids.add(rule.id);
      }
      dynamicRules = [...remaining, ...structuredClone(addRules)];
    }
  },
  action: {
    async setBadgeBackgroundColor({ color }) { badge.color = color; },
    async setBadgeText({ text }) { badge.text = text; }
  },
  downloads: {
    onCreated: { addListener(fn) { listeners.downloadCreated = fn; } },
    onChanged: { addListener(fn) { listeners.downloadChanged = fn; } },
    async search() { return []; }
  },
  webNavigation: {
    onBeforeNavigate: { addListener(fn) { listeners.navigationBefore = fn; } },
    onCommitted: { addListener(fn) { listeners.navigationCommitted = fn; } },
    onErrorOccurred: { addListener(fn) { listeners.navigationError = fn; } }
  },
  tabs: {
    onRemoved: { addListener(fn) { listeners.tabRemoved = fn; } }
  }
};

await import("../background.js");

function send(message, sender = {
  id: extensionId,
  url: "chrome-extension://" + extensionId + "/popup.html"
}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    const keepChannelOpen = listeners.message(message, sender, finish);
    if (keepChannelOpen === false && !settled) {
      finish({ rejected: true });
    }
    setTimeout(() => {
      if (!settled) reject(new Error("Background message response timed out."));
    }, 1000);
  });
}

test("real service worker rejects untrusted message senders", async () => {
  const response = await send({ type: "NEOX_CLEAR_EVENTS" }, {
    id: "ponmlkjihgfedcbaponmlkjihgfedcba",
    url: "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/popup.html"
  });
  assert.equal(response.ok, false);
  assert.match(response.error, /only available to NeoX/);
  assert.equal(state.securityEvents, undefined);
});

test("real service worker initializes state and returns declared capabilities", async () => {
  const response = await send({ type: "NEOX_GET_STATE" });
  assert.equal(response.ok, true);
  assert.deepEqual(response.blockedDomains, []);
  assert.equal(response.settings.localUrlAnalysis, true);
  assert.equal(response.capabilities.liveThreatReputation, false);
  assert.equal(response.capabilities.fileContentScanning, false);
});

test("real service worker rejects malformed settings without mutation", async () => {
  const before = structuredClone(state.neoXSettings);
  const response = await send({
    type: "NEOX_UPDATE_SETTINGS",
    settings: { localUrlAnalysis: "false", unexpected: true }
  });
  assert.equal(response.ok, false);
  assert.deepEqual(state.neoXSettings, before);
});

test("real service worker accepts supported boolean settings only", async () => {
  const response = await send({
    type: "NEOX_UPDATE_SETTINGS",
    settings: { pageScanEnabled: false }
  });
  assert.equal(response.ok, true);
  assert.equal(response.settings.pageScanEnabled, false);
  assert.equal(response.settings.localUrlAnalysis, true);
});

test("real service worker performs local URL analysis without claiming reputation", async () => {
  const response = await send({
    type: "NEOX_ANALYZE_URL",
    url: "https://example.com/login"
  });
  assert.equal(response.ok, true);
  assert.equal(response.analysis.reputationChecked, false);
  assert.equal(typeof response.analysis.status, "string");
});

test("real service worker rejects invalid domains and safely adds/removes valid ones", async () => {
  const rejected = await send({
    type: "NEOX_BLOCK_DOMAIN",
    domain: "co.uk"
  });
  assert.equal(rejected.ok, false);

  const added = await send({
    type: "NEOX_BLOCK_DOMAIN",
    domain: "example.com"
  });
  assert.equal(added.ok, true);
  assert.equal(added.blockedDomains.length, 1);
  assert.equal(dynamicRules.length, 1);

  const removed = await send({
    type: "NEOX_UNBLOCK_DOMAIN",
    domain: "example.com"
  });
  assert.equal(removed.ok, true);
  assert.equal(removed.blockedDomains.length, 0);
  assert.equal(dynamicRules.length, 0);
});

test("real service worker rejects unknown message types", async () => {
  const response = await send({ type: "NEOX_EXECUTE_ARBITRARY_CODE" });
  assert.equal(response.ok, false);
  assert.match(response.error, /Unknown NeoX message/);
});

test("real service worker records suspicious navigation using host metadata only", async () => {
  state.neoXSettings = {
    ...state.neoXSettings,
    navigationProtection: true
  };
  const details = {
    frameId: 0,
    tabId: 44,
    url: "https://paypal-secure.example.net/login"
  };
  listeners.navigationBefore(details);
  listeners.navigationCommitted(details);
  await new Promise(resolve => setTimeout(resolve, 25));

  const event = state.securityEvents.find(item => item.category === "navigation-risk");
  assert.ok(event);
  assert.equal(event.destinationHost, "paypal-secure.example.net");
  assert.equal(event.reputationChecked, false);
  assert.equal(event.fileContentScanned, false);
  assert.equal(JSON.stringify(event).includes("https://"), false);
});

test("navigation monitor respects the user setting and clears retained tab state", async () => {
  const updated = await send({
    type: "NEOX_UPDATE_SETTINGS",
    settings: { navigationProtection: false }
  });
  assert.equal(updated.ok, true);
  const countBefore = state.securityEvents.filter(
    item => item.category === "navigation-risk"
  ).length;
  const details = {
    frameId: 0,
    tabId: 45,
    url: "https://paypal-secure.example.net/login"
  };
  listeners.navigationBefore(details);
  listeners.navigationCommitted(details);
  await new Promise(resolve => setTimeout(resolve, 25));
  const countAfter = state.securityEvents.filter(
    item => item.category === "navigation-risk"
  ).length;
  assert.equal(countAfter, countBefore);
});

test("real service worker correlates redirect navigation events into a privacy-preserving alert", async () => {
  state.neoXSettings = {
    ...state.neoXSettings,
    navigationProtection: true
  };
  const initial = {
    frameId: 0,
    tabId: 46,
    url: "https://paypal-secure.example.net/start"
  };
  listeners.navigationBefore(initial);
  listeners.navigationError({
    ...initial,
    error: "net::ERR_ABORTED"
  });
  listeners.navigationBefore({
    frameId: 0,
    tabId: 46,
    url: "https://example.org/final"
  });
  listeners.navigationCommitted({
    frameId: 0,
    tabId: 46,
    url: "https://example.org/final",
    transitionQualifiers: ["server_redirect"]
  });
  await new Promise(resolve => setTimeout(resolve, 35));

  const event = state.securityEvents.find(
    item => item.category === "navigation-risk" &&
      item.destinationHost === "example.org"
  );
  assert.ok(event);
  assert.equal(event.sourceHost, "paypal-secure.example.net");
  assert.deepEqual(event.redirectHosts, [
    "paypal-secure.example.net",
    "example.org"
  ]);
  assert.equal(JSON.stringify(event).includes("https://"), false);
});
