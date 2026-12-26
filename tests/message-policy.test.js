import test from "node:test";
import assert from "node:assert/strict";
import { isTrustedExtensionSender } from "../security/message-policy.js";

const id = "abcdefghijklmnopabcdefghijklmnop";

test("accepts a popup page from the exact NeoX extension ID", () => {
  assert.equal(isTrustedExtensionSender({
    id,
    url: "chrome-extension://" + id + "/popup.html"
  }, id), true);
});

test("accepts an extension options page from the same extension", () => {
  assert.equal(isTrustedExtensionSender({
    id,
    url: "chrome-extension://" + id + "/options.html"
  }, id), true);
});

test("rejects a different extension ID", () => {
  assert.equal(isTrustedExtensionSender({
    id: "ponmlkjihgfedcbaponmlkjihgfedcba",
    url: "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/popup.html"
  }, id), false);
});

test("rejects same-prefix hostname spoofing", () => {
  assert.equal(isTrustedExtensionSender({
    id,
    url: "chrome-extension://" + id + ".evil.example/popup.html"
  }, id), false);
});

test("rejects web origins claiming an extension sender ID", () => {
  assert.equal(isTrustedExtensionSender({
    id,
    url: "https://example.com/chrome-extension://" + id + "/popup.html"
  }, id), false);
});

test("rejects credentials and malformed sender URLs", () => {
  assert.equal(isTrustedExtensionSender({
    id,
    url: "chrome-extension://attacker@" + id + "/popup.html"
  }, id), false);
  assert.equal(isTrustedExtensionSender({ id, url: "not a URL" }, id), false);
});

test("rejects null, missing and oversized sender records", () => {
  assert.equal(isTrustedExtensionSender(null, id), false);
  assert.equal(isTrustedExtensionSender({ id }, id), false);
  assert.equal(isTrustedExtensionSender({ id, url: "x".repeat(2049) }, id), false);
  assert.equal(isTrustedExtensionSender({ id, url: "chrome-extension://" + id }, "invalid"), false);
});

test("extension URL origin may be opaque and sender validation still succeeds", () => {
  const senderUrl = new URL("chrome-extension://" + id + "/popup.html");
  assert.equal(senderUrl.origin, "null");
  assert.equal(isTrustedExtensionSender({ id, url: senderUrl.href }, id), true);
});

test("rejects non-default ports and malformed extension IDs", () => {
  assert.equal(isTrustedExtensionSender({
    id,
    url: "chrome-extension://" + id + ":1234/popup.html"
  }, id), false);
  assert.equal(isTrustedExtensionSender({
    id,
    url: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html"
  }, "abcdefghijklmnopabcdefghijklmnop-extra"), false);
});
