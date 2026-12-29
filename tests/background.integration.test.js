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
  committed: null
};
const nativeRequests = [];
const recentDownloads = [{
  id: 91, state: "complete", exists: true,
  filename: "C:\\Users\\Test\\Downloads\\sample.exe",
  fileSize: 4096, danger: "safe", startTime: "2026-12-27T08:00:00Z"
}];
const badge = { text: "", color: null };

globalThis.chrome = {
  runtime: {
    id: extensionId,
    onMessage: { addListener(fn) { listeners.message = fn; } },
    onInstalled: { addListener(fn) { listeners.installed = fn; } },
    onStartup: { addListener(fn) { listeners.startup = fn; } },
    connectNative(hostName) {
      assert.equal(hostName, "com.neox.fileguard");
      const messages = [], disconnects = [];
      let disconnected = false;
      return {
        onMessage: { addListener(fn) { messages.push(fn); } },
        onDisconnect: { addListener(fn) { disconnects.push(fn); } },
        postMessage(request) {
          nativeRequests.push(request);
          queueMicrotask(() => {
            const response = request.type === "get_status"
              ? {type:"response",requestId:request.requestId,ok:true,status:"available",
                 message:"Defender status test",antivirusEnabled:true,
                 realTimeProtectionEnabled:true,signatureVersion:"1.2.3"}
              : {type:"response",requestId:request.requestId,ok:true,status:"completed_unverified",
                 message:"Defender command completed; verdict remains unknown.",
                 verdict:"unknown",defenderExitCode:0};
            for (const listener of messages) listener(response);
          });
        },
        disconnect() {
          if (disconnected) return;
          disconnected = true;
          for (const listener of disconnects) listener();
        }
      };
    }
  },
  webNavigation: {
    onCommitted: { addListener(fn) { listeners.committed = fn; } }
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
    async search(query = {}) {
      return Number.isInteger(query.id)
        ? recentDownloads.filter(item => item.id === query.id).map(item => structuredClone(item))
        : recentDownloads.map(item => structuredClone(item)).slice(0, query.limit || 30);
    }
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

test("real service worker rejects an unapproved page from the same extension", async () => {
  const response = await send({ type: "NEOX_CLEAR_EVENTS" }, {
    id: extensionId,
    url: "chrome-extension://" + extensionId + "/background.html"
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


test("service worker records suspicious committed main-frame navigation with host-only metadata", async () => {
  await send({type:"NEOX_UPDATE_SETTINGS",settings:{localUrlAnalysis:true}});
  await listeners.committed({
    tabId:31,frameId:0,url:"https://paypal-login.evil.example/private?token=must-not-persist",
    transitionQualifiers:["server_redirect"]
  });
  await new Promise(resolve => setTimeout(resolve, 10));
  const event=state.securityEvents.find(item=>item.category==="navigation-risk");
  assert.ok(event);
  assert.equal(event.destinationHost,"paypal-login.evil.example");
  assert.equal(event.redirectDetected,true);
  assert.equal(event.riskScore,38);
  const serialized=JSON.stringify(event);
  for(const secret of ["/private","must-not-persist","https://"]) assert.equal(serialized.includes(secret),false);
});

test("service worker respects local URL analysis opt-out for navigation monitoring", async () => {
  await send({type:"NEOX_UPDATE_SETTINGS",settings:{localUrlAnalysis:false}});
  const previousCount=state.securityEvents.filter(item=>item.category==="navigation-risk").length;
  await listeners.committed({
    tabId:32,frameId:0,url:"https://paypal-login.evil.example/",
    transitionQualifiers:["server_redirect"]
  });
  await new Promise(resolve => setTimeout(resolve, 10));
  const nextCount=state.securityEvents.filter(item=>item.category==="navigation-risk").length;
  assert.equal(nextCount,previousCount);
});


test("FileGuard status queries the native host without sending a file path", async () => {
  const response = await send({type:"NEOX_GET_FILEGUARD_STATUS"});
  assert.equal(response.ok,true);
  assert.equal(response.status,"available");
  assert.equal(response.antivirusEnabled,true);
  assert.equal(nativeRequests.at(-1).type,"get_status");
  assert.ok(nativeRequests.at(-1).requestId);
  assert.equal(Object.hasOwn(nativeRequests.at(-1),"filePath"),false);
});

test("FileGuard lists completed downloads using names and IDs, not absolute paths", async () => {
  const response = await send({type:"NEOX_GET_STATE"});
  assert.equal(response.recentScannableDownloads.length,1);
  assert.equal(response.recentScannableDownloads[0].fileName,"sample.exe");
  assert.equal(Object.hasOwn(response.recentScannableDownloads[0],"filename"),false);
  assert.equal(JSON.stringify(response.recentScannableDownloads).includes("C:"),false);
});

test("FileGuard resolves completed Chrome download IDs and records no absolute path", async () => {
  const response = await send({type:"NEOX_SCAN_DOWNLOAD",downloadId:91});
  assert.equal(response.ok,true);
  assert.equal(response.status,"completed_unverified");
  assert.equal(response.verdict,"unknown");
  const request = nativeRequests.at(-1);
  assert.equal(request.type,"scan_download");
  assert.equal(request.downloadId,91);
  assert.match(request.filePath,/Downloads\\sample\.exe$/);
  const event = state.securityEvents.find(item=>item.category==="fileguard-scan");
  assert.ok(event);
  assert.equal(event.fileName,"sample.exe");
  assert.equal(event.verdict,"unknown");
  assert.equal(event.independentNeoXScan,false);
  assert.equal(JSON.stringify(event).includes("C:"),false);
});

test("FileGuard refuses incomplete and missing downloads before opening the native host", async () => {
  const before = nativeRequests.length;
  recentDownloads[0].state = "in_progress";
  const incomplete = await send({type:"NEOX_SCAN_DOWNLOAD",downloadId:91});
  assert.equal(incomplete.ok,false);
  assert.equal(incomplete.status,"download_unavailable");
  assert.equal(nativeRequests.length,before);
  recentDownloads[0].state = "complete";
  const missing = await send({type:"NEOX_SCAN_DOWNLOAD",downloadId:999});
  assert.equal(missing.ok,false);
  assert.equal(nativeRequests.length,before);
});

test("FileGuard rejects malformed download IDs", async () => {
  const requestCountBefore = nativeRequests.length;
  const response = await send({type:"NEOX_SCAN_DOWNLOAD",downloadId:"91"});
  assert.equal(response.ok,false);
  assert.equal(response.status,"invalid_request");
  assert.equal(nativeRequests.length,requestCountBefore);
});
