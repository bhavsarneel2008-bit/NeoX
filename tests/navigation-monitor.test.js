import test from "node:test";
import assert from "node:assert/strict";
import { createNavigationMonitor } from "../security/navigation-monitor.js";

function createHarness(options = {}) {
  let clock = 1000;
  const alerts = [];
  const monitor = createNavigationMonitor({
    analyze(url) {
      const parsed = new URL(url);
      const risky = parsed.hostname.startsWith("risk-");
      return {
        riskScore: risky ? 42 : parsed.protocol === "http:" ? 18 : 0,
        signals: risky ? [{ id: "test-risk", title: "Test risk indicator", severity: "high" }] : []
      };
    },
    onAlert: async (event) => alerts.push(event),
    now: () => clock,
    ...options
  });
  return { monitor, alerts, advance(ms) { clock += ms; } };
}

test("tracks only bounded top-level HTTP and HTTPS navigations", () => {
  const h = createHarness();
  assert.equal(h.monitor.onBeforeNavigate({tabId:1,processId:10,frameId:1,url:"https://risk-child.example/"}), false);
  assert.equal(h.monitor.onBeforeNavigate({tabId:1,processId:10,frameId:0,url:"file:///etc/passwd"}), false);
  assert.equal(h.monitor.onBeforeNavigate({tabId:1,processId:10,frameId:0,url:"https://safe.example/"}), true);
  assert.equal(h.monitor.getTrackedSessionCount(), 1);
});

test("keeps overlapping provisional processes in separate sessions", async () => {
  const h = createHarness();
  h.monitor.onBeforeNavigate({tabId:7,processId:100,frameId:0,url:"https://risk-old.example/"});
  h.monitor.onBeforeNavigate({tabId:7,processId:200,frameId:0,url:"https://safe-new.example/"});
  await h.monitor.onCommitted({tabId:7,processId:200,frameId:0,url:"https://safe-new.example/",transitionQualifiers:[]});
  assert.equal(h.alerts.length, 0);
  assert.equal(h.monitor.getTrackedSessionCount(), 1);
  await h.monitor.onCommitted({tabId:7,processId:100,frameId:0,url:"https://risk-old.example/",transitionQualifiers:[]});
  assert.equal(h.alerts.length, 1);
  assert.equal(h.alerts[0].destinationHost, "risk-old.example");
});

test("alerts on risky redirect sequences and persists host-only metadata", async () => {
  const h = createHarness();
  h.monitor.onBeforeNavigate({tabId:2,processId:20,frameId:0,url:"https://risk-start.example/private?token=do-not-store"});
  h.monitor.onBeforeNavigate({tabId:2,processId:20,frameId:0,url:"https://final.example/login?session=secret"});
  const alerted = await h.monitor.onCommitted({
    tabId:2,processId:20,frameId:0,url:"https://final.example/login?session=secret",
    transitionQualifiers:["server_redirect"]
  });
  assert.equal(alerted, true);
  assert.equal(h.alerts.length, 1);
  assert.equal(h.alerts[0].category, "navigation-risk");
  assert.equal(h.alerts[0].sourceHost, "risk-start.example");
  assert.equal(h.alerts[0].destinationHost, "final.example");
  assert.deepEqual(h.alerts[0].redirectHosts, ["risk-start.example","final.example"]);
  assert.equal(h.alerts[0].riskScore, 42);
  const serialized = JSON.stringify(h.alerts[0]);
  for (const secret of ["/private","do-not-store","session=secret","https://"]) assert.equal(serialized.includes(secret), false);
  assert.equal(h.monitor.getTrackedSessionCount(), 0);
});

test("does not alert on clean navigation or weak direct HTTP without redirect evidence", async () => {
  const h = createHarness();
  h.monitor.onBeforeNavigate({tabId:3,processId:30,frameId:0,url:"https://safe.example/"});
  assert.equal(await h.monitor.onCommitted({tabId:3,processId:30,frameId:0,url:"https://safe.example/",transitionQualifiers:[]}), false);
  h.monitor.onBeforeNavigate({tabId:4,processId:40,frameId:0,url:"http://plain.example/"});
  assert.equal(await h.monitor.onCommitted({tabId:4,processId:40,frameId:0,url:"http://plain.example/",transitionQualifiers:[]}), false);
  assert.equal(h.alerts.length, 0);
});

test("allows a moderate-risk redirect to trigger an advisory alert", async () => {
  const h = createHarness();
  h.monitor.onBeforeNavigate({tabId:5,processId:50,frameId:0,url:"http://plain.example/"});
  h.monitor.onBeforeNavigate({tabId:5,processId:50,frameId:0,url:"https://safe.example/"});
  assert.equal(await h.monitor.onCommitted({tabId:5,processId:50,frameId:0,url:"https://safe.example/",transitionQualifiers:["client_redirect"]}), true);
  assert.equal(h.alerts[0].riskLevel, "elevated");
});

test("expires stale sessions before scoring the final destination", async () => {
  const h = createHarness({ttlMs:2000});
  h.monitor.onBeforeNavigate({tabId:6,processId:60,frameId:0,url:"https://risk-stale.example/"});
  h.advance(2500);
  assert.equal(await h.monitor.onCommitted({tabId:6,processId:60,frameId:0,url:"https://safe.example/",transitionQualifiers:[]}), false);
  assert.equal(h.alerts.length, 0);
});

test("bounds pending sessions and clears them after errors and tab removal", () => {
  const h = createHarness({maxTabs:2});
  for (let tabId=1;tabId<=3;tabId+=1) h.monitor.onBeforeNavigate({
    tabId,processId:tabId*10,frameId:0,url:"https://safe-"+tabId+".example/"
  });
  assert.equal(h.monitor.getTrackedSessionCount(), 2);
  h.monitor.onErrorOccurred({tabId:2,processId:20,frameId:0});
  assert.equal(h.monitor.getTrackedSessionCount(), 1);
  h.monitor.onTabRemoved(3);
  assert.equal(h.monitor.getTrackedSessionCount(), 0);
});

test("analysis failures fail closed without generating fabricated alerts", async () => {
  const h = createHarness({analyze(){throw new Error("analysis failed");}});
  h.monitor.onBeforeNavigate({tabId:9,processId:90,frameId:0,url:"https://risk-failure.example/"});
  assert.equal(await h.monitor.onCommitted({tabId:9,processId:90,frameId:0,url:"https://risk-failure.example/",transitionQualifiers:[]}), false);
  assert.equal(h.alerts.length, 0);
});
