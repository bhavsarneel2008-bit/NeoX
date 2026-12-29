import test from "node:test";
import assert from "node:assert/strict";
import { createNavigationMonitor } from "../security/navigation-monitor.js";

function suspiciousUrl(url) {
  const parsed = new URL(url);
  const suspicious = parsed.hostname.includes("paypal-secure");
  return {
    riskScore: suspicious ? 38 : 0,
    signals: suspicious
      ? [{ id: "brand-lookalike", title: "Possible brand impersonation", severity: "high" }]
      : []
  };
}

test("ignores subframes, invalid tab identifiers and non-web schemes", () => {
  const alerts = [];
  const monitor = createNavigationMonitor({
    analyze: suspiciousUrl,
    onAlert: async event => alerts.push(event)
  });
  assert.equal(monitor.onBeforeNavigate({
    frameId: 2, tabId: 1, url: "https://paypal-secure.example.net/"
  }), false);
  assert.equal(monitor.onBeforeNavigate({
    frameId: 0, tabId: -1, url: "https://paypal-secure.example.net/"
  }), false);
  assert.equal(monitor.onBeforeNavigate({
    frameId: 0, tabId: 1, url: "chrome://settings/"
  }), false);
  assert.equal(monitor.getTrackedTabCount(), 0);
  assert.equal(alerts.length, 0);
});

test("alerts on a suspicious main-frame URL and exposes host metadata only", async () => {
  const alerts = [];
  const monitor = createNavigationMonitor({
    analyze: suspiciousUrl,
    onAlert: async event => alerts.push(event)
  });
  const details = {
    frameId: 0,
    tabId: 3,
    url: "https://paypal-secure.example.net/login"
  };
  assert.equal(monitor.onBeforeNavigate(details), true);
  assert.equal(await monitor.onCommitted(details), true);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].category, "navigation-risk");
  assert.equal(alerts[0].destinationHost, "paypal-secure.example.net");
  assert.equal(alerts[0].reputationChecked, false);
  assert.equal(alerts[0].fileContentScanned, false);
  assert.equal(JSON.stringify(alerts[0]).includes("https://"), false);
  assert.equal(monitor.getTrackedTabCount(), 0);
});

test("correlates a risky hop with a benign destination without retaining full URLs", async () => {
  const alerts = [];
  const monitor = createNavigationMonitor({
    analyze: suspiciousUrl,
    onAlert: async event => alerts.push(event)
  });
  monitor.onBeforeNavigate({
    frameId: 0, tabId: 4, url: "https://paypal-secure.example.net/redirect"
  });
  monitor.onBeforeNavigate({
    frameId: 0, tabId: 4, url: "https://example.org/final"
  });
  assert.equal(await monitor.onCommitted({
    frameId: 0,
    tabId: 4,
    url: "https://example.org/final",
    transitionQualifiers: ["server_redirect"]
  }), true);
  assert.equal(alerts[0].title, "Suspicious redirect chain detected");
  assert.equal(alerts[0].sourceHost, "paypal-secure.example.net");
  assert.equal(alerts[0].destinationHost, "example.org");
  assert.equal(alerts[0].redirectHops, 1);
  assert.deepEqual(alerts[0].redirectHosts, [
    "paypal-secure.example.net",
    "example.org"
  ]);
});

test("does not alert for a benign cross-host redirect", async () => {
  const alerts = [];
  const monitor = createNavigationMonitor({
    analyze: suspiciousUrl,
    onAlert: async event => alerts.push(event)
  });
  monitor.onBeforeNavigate({ frameId: 0, tabId: 5, url: "https://example.net/" });
  monitor.onBeforeNavigate({ frameId: 0, tabId: 5, url: "https://example.org/" });
  assert.equal(await monitor.onCommitted({
    frameId: 0,
    tabId: 5,
    url: "https://example.org/",
    transitionQualifiers: ["server_redirect"]
  }), false);
  assert.equal(alerts.length, 0);
});

test("expires stale redirect chains before analysis", async () => {
  let timestamp = 1000;
  const alerts = [];
  const monitor = createNavigationMonitor({
    analyze: suspiciousUrl,
    onAlert: async event => alerts.push(event),
    now: () => timestamp,
    ttlMs: 100
  });
  monitor.onBeforeNavigate({
    frameId: 0, tabId: 6, url: "https://paypal-secure.example.net/"
  });
  timestamp += 101;
  await monitor.onCommitted({
    frameId: 0, tabId: 6, url: "https://example.org/"
  });
  assert.equal(alerts.length, 0);
});

test("bounds retained tabs and redirect hops", () => {
  const monitor = createNavigationMonitor({
    analyze: suspiciousUrl,
    onAlert: async () => {},
    maxTabs: 2,
    maxHops: 2
  });
  for (const tabId of [1, 2, 3]) {
    monitor.onBeforeNavigate({
      frameId: 0, tabId, url: "https://example" + tabId + ".org/"
    });
  }
  assert.equal(monitor.getTrackedTabCount(), 2);
  monitor.onBeforeNavigate({ frameId: 0, tabId: 3, url: "https://example4.org/" });
  monitor.onBeforeNavigate({ frameId: 0, tabId: 3, url: "https://example5.org/" });
  assert.equal(monitor.getTrackedTabCount(), 2);
});

test("keeps bounded redirect context across intermediate errors and clears it on removal or disable", () => {
  const monitor = createNavigationMonitor({
    analyze: suspiciousUrl,
    onAlert: async () => {}
  });
  for (const tabId of [1, 2, 3]) {
    monitor.onBeforeNavigate({ frameId: 0, tabId, url: "https://example.org/" });
  }
  assert.equal(monitor.onErrorOccurred({
    frameId: 0, tabId: 1, error: "net::ERR_ABORTED"
  }), true);
  assert.equal(monitor.getTrackedTabCount(), 3);
  monitor.onTabRemoved(2);
  assert.equal(monitor.getTrackedTabCount(), 2);
  monitor.clearTab(1);
  assert.equal(monitor.getTrackedTabCount(), 1);
  monitor.clearAll();
  assert.equal(monitor.getTrackedTabCount(), 0);
});

test("preserves a suspicious redirect chain across an intermediate navigation error", async () => {
  const alerts = [];
  const monitor = createNavigationMonitor({
    analyze: suspiciousUrl,
    onAlert: async event => alerts.push(event)
  });
  monitor.onBeforeNavigate({
    frameId: 0, tabId: 8, url: "https://paypal-secure.example.net/start"
  });
  monitor.onErrorOccurred({
    frameId: 0,
    tabId: 8,
    url: "https://paypal-secure.example.net/start",
    error: "net::ERR_ABORTED"
  });
  monitor.onBeforeNavigate({
    frameId: 0, tabId: 8, url: "https://example.org/final"
  });
  assert.equal(await monitor.onCommitted({
    frameId: 0,
    tabId: 8,
    url: "https://example.org/final",
    transitionQualifiers: ["server_redirect"]
  }), true);
  assert.equal(alerts[0].sourceHost, "paypal-secure.example.net");
  assert.equal(alerts[0].destinationHost, "example.org");
});

test("rejects invalid bounds and missing callbacks", () => {
  assert.throws(() => createNavigationMonitor({}), /callbacks are required/);
  assert.throws(() => createNavigationMonitor({
    analyze: suspiciousUrl,
    onAlert: async () => {},
    maxHops: 0
  }), /bounds must be positive/);
});
