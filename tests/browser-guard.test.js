import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../security/browser-guard.js", import.meta.url), "utf8");
const sandbox = { URL, globalThis: {} };
vm.runInNewContext(source, sandbox, { timeout: 1000 });
const guard = sandbox.globalThis.NeoXBrowserGuard;

test("flags HTTPS to HTTP links even without other URL heuristics", () => {
  const result = guard.inspectLinkTarget("http://example.com/login", "https://portal.example/");
  assert.equal(result.shouldWarn, true);
  assert.equal(result.isDowngrade, true);
});

test("flags obvious brand impersonation links", () => {
  const result = guard.inspectLinkTarget("https://paypal-login-example.test/", "https://news.example/");
  assert.equal(result.shouldWarn, true);
  assert.ok(result.signals.some(signal => signal.id === "possible-brand-impersonation"));
});

test("does not warn for normal same-origin HTTPS links", () => {
  const result = guard.inspectLinkTarget("/account/settings", "https://example.com/");
  assert.equal(result.shouldWarn, false);
  assert.equal(result.sameOrigin, true);
});

test("hard blocks javascript, data, vbscript and file URL schemes", () => {
  for (const href of ["javascript:alert(1)", "data:text/html,hello", "vbscript:msgbox(1)", "file:///C:/Windows/win.ini"]) {
    const result = guard.inspectLinkTarget(href, "https://example.com/");
    assert.equal(result.shouldWarn, true);
    assert.equal(result.hardBlock, true);
  }
});

test("flags password form submission from HTTPS to HTTP as hard block", () => {
  const result = guard.inspectFormSubmission({
    pageUrl: "https://login.example/",
    actionUrl: "http://collector.example/submit",
    method: "post",
    hasPassword: true
  });
  assert.equal(result.shouldWarn, true);
  assert.equal(result.hardBlock, true);
  assert.equal(result.reason, "insecure-password-submission");
});

test("flags password form GET submissions", () => {
  const result = guard.inspectFormSubmission({
    pageUrl: "https://login.example/",
    actionUrl: "https://login.example/session",
    method: "get",
    hasPassword: true
  });
  assert.equal(result.shouldWarn, true);
  assert.equal(result.hardBlock, true);
  assert.equal(result.reason, "password-form-get");
});

test("cross-origin password form is warned but not hard-blocked", () => {
  const result = guard.inspectFormSubmission({
    pageUrl: "https://shop.example/",
    actionUrl: "https://identity.example/login",
    method: "post",
    hasPassword: true
  });
  assert.equal(result.shouldWarn, true);
  assert.equal(result.hardBlock, false);
});

test("non-password forms are not flagged solely for cross-origin submission", () => {
  const result = guard.inspectFormSubmission({
    pageUrl: "https://shop.example/",
    actionUrl: "https://payments.example/submit",
    method: "post",
    hasPassword: false
  });
  assert.equal(result.shouldWarn, false);
});

test("bounded input rejects oversized link and form values", () => {
  assert.equal(guard.inspectLinkTarget("https://example.com/" + "x".repeat(5000), "https://example.com/").shouldWarn, false);
  assert.equal(guard.inspectFormSubmission({pageUrl:"x".repeat(5000),actionUrl:"https://example.com"}).shouldWarn,false);
});

test("blocks password submission to HTTP even when the source page is also HTTP", () => {
  const result = guard.inspectFormSubmission({
    pageUrl: "http://login.example/",
    actionUrl: "http://collector.example/submit",
    method: "post",
    hasPassword: true
  });
  assert.equal(result.hardBlock, true);
  assert.equal(result.reason, "insecure-password-submission");
});

test("detects unsafe form destinations independently of the page scheme", () => {
  const result = guard.inspectFormSubmission({
    pageUrl: "https://login.example/",
    actionUrl: "javascript:fetch('https://attacker.example')",
    method: "post",
    hasPassword: true
  });
  assert.equal(result.hardBlock, true);
  assert.equal(result.reason, "non-web-form-action");
});

test("does not block ordinary POST password forms to same-origin HTTPS", () => {
  const result = guard.inspectFormSubmission({
    pageUrl: "https://login.example/",
    actionUrl: "/session",
    method: "post",
    hasPassword: true
  });
  assert.equal(result.shouldWarn, false);
  assert.equal(result.hardBlock, false);
});
