import test from "node:test";
import assert from "node:assert/strict";
import { createNavigationMonitor } from "../security/navigation-monitor.js";

function createHarness({ score = 42, analyzeError = false } = {}) {
  const alerts = [];
  const calls = [];
  const monitor = createNavigationMonitor({
    analyze(url) {
      calls.push(url);
      if (analyzeError) throw new Error("analysis failed");
      return {
        riskScore: score,
        signals: [
          { id: "local-risk", title: "Local risk indicator", severity: "high" },
          { id: "local-risk", title: "Duplicate indicator", severity: "high" }
        ]
      };
    },
    onAlert: async (event) => alerts.push(event)
  });
  return { monitor, alerts, calls };
}

test("scores only committed top-level HTTP and HTTPS destinations", async () => {
  const h = createHarness();
  assert.equal(await h.monitor.onCommitted({
    tabId: 1, frameId: 1, url: "https://risk.example/", transitionQualifiers: []
  }), false);
  assert.equal(await h.monitor.onCommitted({
    tabId: 1, frameId: 0, url: "file:///etc/passwd", transitionQualifiers: []
  }), false);
  assert.equal(await h.monitor.onCommitted({
    tabId: 1, frameId: 0, url: "https://risk.example/", transitionQualifiers: []
  }), true);
  assert.deepEqual(h.alerts.map(a => a.destinationHost), ["risk.example"]);
});

test("uses Chrome redirect qualifiers and keeps only committed destination metadata", async () => {
  const h = createHarness({ score: 18 });
  const committedUrl = "https://final.example/login?session=secret#fragment";
  assert.equal(await h.monitor.onCommitted({
    tabId: 2, frameId: 0, url: committedUrl, transitionQualifiers: ["server_redirect"]
  }), true);
  assert.equal(h.alerts.length, 1);
  assert.equal(h.alerts[0].redirectDetected, true);
  assert.equal(h.alerts[0].destinationHost, "final.example");
  assert.equal(h.alerts[0].riskScore, 18);
  const serialized = JSON.stringify(h.alerts[0]);
  for (const secret of ["https://", "/login", "session=secret", "fragment"]) {
    assert.equal(serialized.includes(secret), false);
  }
  assert.equal(h.calls[0], committedUrl);
});

test("does not alert on low-risk direct or redirected destinations", async () => {
  const h = createHarness({ score: 10 });
  assert.equal(await h.monitor.onCommitted({
    tabId: 3, frameId: 0, url: "https://safe.example/", transitionQualifiers: []
  }), false);
  assert.equal(await h.monitor.onCommitted({
    tabId: 4, frameId: 0, url: "https://safe.example/", transitionQualifiers: ["client_redirect"]
  }), false);
  assert.equal(h.alerts.length, 0);
});

test("does not fabricate alerts when URL analysis throws or returns no result", async () => {
  const h = createHarness({ analyzeError: true });
  assert.equal(await h.monitor.onCommitted({
    tabId: 5, frameId: 0, url: "https://risk.example/", transitionQualifiers: []
  }), false);
  const empty = createNavigationMonitor({
    analyze: () => null,
    onAlert: async () => { throw new Error("must not be called"); }
  });
  assert.equal(await empty.onCommitted({
    tabId: 6, frameId: 0, url: "https://risk.example/", transitionQualifiers: []
  }), false);
  assert.equal(h.alerts.length, 0);
});

test("bounds scores, signal count and signal field lengths", async () => {
  const h = createHarness({ score: 900 });
  assert.equal(await h.monitor.onCommitted({
    tabId: 7, frameId: 0, url: "https://risk.example/", transitionQualifiers: []
  }), true);
  assert.equal(h.alerts[0].riskScore, 100);
  assert.equal(h.alerts[0].signals.length, 1);
  assert.equal(h.alerts[0].signals[0].id, "local-risk");
});

test("rejects malformed, oversized and unsupported navigation inputs", async () => {
  const h = createHarness();
  for (const details of [
    null,
    {tabId:1,frameId:0,url:"x".repeat(4097)},
    {tabId:1,frameId:0,url:"javascript:alert(1)"},
    {tabId:-1,frameId:0,url:"https://risk.example/"},
    {tabId:1,frameId:0,url:"not a url"}
  ]) {
    assert.equal(await h.monitor.onCommitted(details), false);
  }
  assert.equal(h.alerts.length, 0);
  assert.equal(h.calls.length, 0);
});
