import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../security/scam-analyzer.js", import.meta.url), "utf8");
const sandbox = { URL, globalThis: {} };
vm.runInNewContext(source, sandbox, { timeout: 1000 });
const analyze = sandbox.globalThis.NeoXScamAnalyzer.analyzeScamSignals;

test("urgency plus credential requests creates a contextual signal", () => {
  const findings = analyze({ visibleText: "URGENT: verify your account immediately or it will be suspended." });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, "combined-social-engineering-language");
});

test("numeric time windows are matched correctly", () => {
  const findings = analyze({ visibleText: "Act now. Within 5 minutes, pay a fee to claim your prize." });
  assert.ok(findings.some((finding) => finding.id === "combined-social-engineering-language"));
});

test("urgency alone is not enough to create a scam finding", () => {
  const findings = analyze({ visibleText: "Urgent: the office closes in one hour." });
  assert.equal(findings.length, 0);
});

test("visible text is bounded and does not return matched webpage text", () => {
  const privateText = "URGENT verify your account immediately " + "x".repeat(50000);
  const findings = analyze({ visibleText: privateText });
  assert.ok(findings.length > 0);
  assert.ok(!JSON.stringify(findings).includes("x".repeat(100)));
  assert.ok(JSON.stringify(findings).length < 2000);
});

test("HTTPS password form posting to HTTP is high severity", () => {
  const findings = analyze({
    forms: [{ passwordFieldCount: 1, pageUrl: "https://login.example", actionUrl: "http://collector.example/submit" }]
  });
  assert.equal(findings[0].id, "insecure-credential-form-action");
  assert.equal(findings[0].severity, "high");
});

test("cross-origin password form is advisory, not definitive phishing classification", () => {
  const findings = analyze({
    forms: [{ passwordFieldCount: 1, pageUrl: "https://shop.example", actionUrl: "https://identity.example/login" }]
  });
  assert.equal(findings[0].id, "cross-origin-credential-form");
  assert.equal(findings[0].severity, "medium");
});

test("same-origin password form does not create a cross-origin finding", () => {
  const findings = analyze({
    forms: [{ passwordFieldCount: 1, pageUrl: "https://login.example", actionUrl: "/session" }]
  });
  assert.equal(findings.length, 0);
});

test("no password form and neutral content produce no findings", () => {
  assert.equal(analyze({ visibleText: "Welcome to our website.", forms: [] }).length, 0);
});
