import test from "node:test";
import assert from "node:assert/strict";
import { inspectLinkTarget, inspectFormSubmission } from "../security/browser-guard.js";

test("flags HTTPS to HTTP links even without other URL heuristics", () => {
  const result = inspectLinkTarget("http://example.com/login", "https://portal.example/");
  assert.equal(result.shouldWarn, true);
  assert.equal(result.isDowngrade, true);
});

test("flags obvious brand impersonation links", () => {
  const result = inspectLinkTarget("https://paypal-login-example.test/", "https://news.example/");
  assert.equal(result.shouldWarn, true);
  assert.ok(result.signals.some((signal) => signal.id === "possible-brand-impersonation"));
});

test("does not warn for normal same-origin HTTPS links", () => {
  const result = inspectLinkTarget("/account/settings", "https://example.com/");
  assert.equal(result.shouldWarn, false);
  assert.equal(result.sameOrigin, true);
});

test("rejects javascript and data link schemes before navigation", () => {
  for (const href of ["javascript:alert(1)", "data:text/html,hello", "vbscript:msgbox(1)"]) {
    const result = inspectLinkTarget(href, "https://example.com/");
    assert.equal(result.shouldWarn, true);
    assert.equal(result.hardBlock, true);
  }
});

test("flags password form submission from HTTPS to HTTP as hard block", () => {
  const result = inspectFormSubmission({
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
  const result = inspectFormSubmission({
    pageUrl: "https://login.example/",
    actionUrl: "https://login.example/session",
    method: "get",
    hasPassword: true
  });
  assert.equal(result.shouldWarn, true);
  assert.equal(result.hardBlock, true);
  assert.equal(result.reason, "password-form-get");
});

test("cross-origin password form is warned but not automatically hard-blocked", () => {
  const result = inspectFormSubmission({
    pageUrl: "https://shop.example/",
    actionUrl: "https://identity.example/login",
    method: "post",
    hasPassword: true
  });
  assert.equal(result.shouldWarn, true);
  assert.equal(result.hardBlock, false);
});

test("non-password forms are not flagged solely for cross-origin submission", () => {
  const result = inspectFormSubmission({
    pageUrl: "https://shop.example/",
    actionUrl: "https://payments.example/submit",
    method: "post",
    hasPassword: false
  });
  assert.equal(result.shouldWarn, false);
});

test("bounded input rejects oversized link and form values", () => {
  assert.equal(inspectLinkTarget("https://example.com/" + "x".repeat(5000), "https://example.com/").shouldWarn, false);
  assert.equal(inspectFormSubmission({pageUrl:"x".repeat(5000),actionUrl:"https://example.com"}).shouldWarn,false);
});
