import test from "node:test";
import assert from "node:assert/strict";
import { analyzeUrl } from "../security/url-analyzer.js";

test("valid HTTPS URL has no obvious local anomalies", () => {
  const result = analyzeUrl("https://example.org/account");
  assert.equal(result.status, "analyzed");
  assert.equal(result.riskLevel, "low");
  assert.equal(result.reputationChecked, false);
});

test("HTTP is reported as an unencrypted transport signal, not proof of malware", () => {
  const result = analyzeUrl("http://example.org/");
  assert.ok(result.signals.some((signal) => signal.id === "unencrypted-http"));
  assert.equal(result.riskLevel, "moderate");
});

test("embedded URL credentials produce a high-severity signal", () => {
  const result = analyzeUrl("https://user:pass@example.org/");
  assert.ok(result.signals.some((signal) => signal.id === "embedded-credentials"));
});

test("a direct IP host is identified", () => {
  const result = analyzeUrl("https://192.0.2.10/login");
  assert.ok(result.signals.some((signal) => signal.id === "ip-host"));
});

test("punycode hostname receives an internationalized-host signal", () => {
  const result = analyzeUrl("https://xn--e1afmkfd.example/");
  assert.ok(result.signals.some((signal) => signal.id === "punycode-host"));
});

test("a brand-like hostname label is flagged conservatively", () => {
  const result = analyzeUrl("https://paypal-secure.example.net/login");
  assert.ok(result.signals.some((signal) => signal.id === "possible-brand-impersonation"));
});

test("an official host on the local allowlist is not flagged for brand impersonation", () => {
  const result = analyzeUrl("https://www.paypal.com/signin");
  assert.ok(!result.signals.some((signal) => signal.id === "possible-brand-impersonation"));
});

test("internal browser pages are reported as unsupported", () => {
  const result = analyzeUrl("chrome://extensions");
  assert.equal(result.status, "unsupported");
});

test("malformed and oversized input is rejected", () => {
  assert.equal(analyzeUrl("not a URL").status, "invalid");
  assert.equal(analyzeUrl("x".repeat(4097)).status, "invalid");
});
