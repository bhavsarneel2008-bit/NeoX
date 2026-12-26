import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../security/trusted-origins.js", import.meta.url), "utf8");
const sandbox = { URL, globalThis: {} };
vm.runInNewContext(source, sandbox, { timeout: 1000 });
const trust = sandbox.globalThis.NeoXTrustUtils;

test("normalizes canonical HTTP and HTTPS origins", () => {
  assert.deepEqual(Array.from(trust.normalizeTrustedOrigins([
    "https://example.com",
    "http://example.org"
  ])), ["https://example.com", "http://example.org"]);
});

test("rejects paths, credentials, non-web schemes and malformed entries", () => {
  assert.equal(trust.normalizeTrustedOrigins([
    "https://example.com/path",
    "https://user:pass@example.net",
    "javascript:alert(1)",
    "not a URL",
    null,
    123
  ]).length, 0);
});

test("removes duplicate origins and default-port aliases", () => {
  const list = trust.normalizeTrustedOrigins([
    "https://example.com",
    "https://example.com",
    "https://example.com:443"
  ]);
  assert.deepEqual(Array.from(list), ["https://example.com"]);
});

test("limits stored trust origins to 500", () => {
  const origins = Array.from({ length: 600 }, (_, i) => "https://site" + i + ".example");
  assert.equal(trust.normalizeTrustedOrigins(origins).length, 500);
});

test("adds a canonical current origin exactly once", () => {
  const once = trust.addTrustedOrigin([], "https://example.com");
  assert.equal(once.ok, true);
  assert.equal(once.changed, true);
  const twice = trust.addTrustedOrigin(once.origins, "https://example.com");
  assert.equal(twice.changed, false);
  assert.equal(twice.origins.length, 1);
});

test("refuses invalid or non-canonical trust additions", () => {
  for (const origin of [
    "https://example.com/path",
    "https://user@example.com",
    "javascript:alert(1)",
    "not a URL"
  ]) {
    assert.equal(trust.addTrustedOrigin([], origin).ok, false);
  }
});

test("rejects additions after the trust list reaches its cap", () => {
  const origins = Array.from({ length: 500 }, (_, i) => "https://site" + i + ".example");
  const result = trust.addTrustedOrigin(origins, "https://new.example");
  assert.equal(result.ok, false);
  assert.equal(result.origins.length, 500);
});

test("removes an origin without modifying the input list", () => {
  const input = ["https://one.example", "https://two.example"];
  const result = trust.removeTrustedOrigin(input, "https://one.example");
  assert.deepEqual(Array.from(result), ["https://two.example"]);
  assert.equal(input.length, 2);
});

test("accepts only exact NeoX popup and options pages", () => {
  const id = "abcdefghijklmnopabcdefghijklmnop";
  for (const page of ["/popup.html", "/options.html"]) {
    assert.equal(trust.isTrustedExtensionPage({
      id,
      url: "chrome-extension://" + id + page
    }, id), true);
  }
});

test("rejects wrong extension pages, paths and URL authority tricks", () => {
  const id = "abcdefghijklmnopabcdefghijklmnop";
  const cases = [
    { id, url: "https://example.com/popup.html" },
    { id, url: "chrome-extension://" + id + ".evil.example/popup.html" },
    { id, url: "chrome-extension://attacker@" + id + "/popup.html" },
    { id, url: "chrome-extension://" + id + ":1234/popup.html" },
    { id, url: "chrome-extension://" + id + "/background.js" },
    { id, url: "chrome-extension://" + id + "/popup.html?x=1" },
    { id, url: "chrome-extension://" + id + "/popup.html#x" },
    { id, url: "x".repeat(2049) },
    null
  ];
  for (const sender of cases) {
    assert.equal(trust.isTrustedExtensionPage(sender, id), false);
  }
});

test("rejects malformed extension IDs and unsafe caller-supplied paths", () => {
  const id = "abcdefghijklmnopabcdefghijklmnop";
  assert.equal(trust.isTrustedExtensionPage({
    id, url: "chrome-extension://" + id + "/popup.html"
  }, "invalid"), false);
  assert.equal(trust.isTrustedExtensionPage({
    id, url: "chrome-extension://" + id + "/popup.html"
  }, id, ["/background.js"]), false);
});
