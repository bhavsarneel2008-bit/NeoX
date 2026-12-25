import test from "node:test";
import assert from "node:assert/strict";
import {
  normalizeDomain,
  hashDomain,
  chooseRuleId,
  isNeoXRuleId,
  buildBlockRule,
  MAX_BLOCKED_DOMAINS,
  isPublicSuffix,
  getPublicSuffixLabelCount
} from "../security/domain-blocklist.js";

test("normalizes HTTPS URLs to their ASCII hostname", () => {
  assert.equal(normalizeDomain("https://Example.com/"), "example.com");
  assert.match(normalizeDomain("bücher.example"), /^xn--/);
});

test("does not broaden a www-prefixed domain to its parent", () => {
  assert.equal(normalizeDomain("www.example.com"), "www.example.com");
});

test("rejects credentials, paths, query strings, fragments and ports", () => {
  for (const value of [
    "https://user@example.com/",
    "example.com/login",
    "https://example.com/?next=1",
    "https://example.com/#hash",
    "example.com:8443"
  ]) {
    assert.throws(() => normalizeDomain(value));
  }
});

test("rejects wildcard, IP literal, local host and unsupported schemes", () => {
  for (const value of [
    "*.example.com",
    "192.0.2.1",
    "localhost",
    "ftp://example.com"
  ]) {
    assert.throws(() => normalizeDomain(value));
  }
});

test("normalizes domain case and trailing dot", () => {
  assert.equal(normalizeDomain("EXAMPLE.COM."), "example.com");
});

test("rule identifiers are deterministic and inside the NeoX range", () => {
  const id = hashDomain("example.com");
  assert.equal(id, hashDomain("example.com"));
  assert.equal(isNeoXRuleId(id), true);
  assert.equal(isNeoXRuleId(1), false);
});

test("collision resolver finds a free ID", () => {
  const initial = hashDomain("example.com");
  const chosen = chooseRuleId("example.com", new Set([initial]));
  assert.notEqual(chosen, initial);
  assert.equal(isNeoXRuleId(chosen), true);
});

test("block rules match the exact domain and its subdomains", () => {
  assert.deepEqual(buildBlockRule("example.com", 50001), {
    id: 50001,
    priority: 1,
    action: { type: "block" },
    condition: { urlFilter: "||example.com^" }
  });
});

test("blocklist safety cap is explicit", () => {
  assert.equal(MAX_BLOCKED_DOMAINS, 1000);
});

test("rejects ICANN public suffixes and multi-label public suffixes", () => {
  for (const domain of ["com", "co.uk", "org.in", "co.in", "com.au"]) {
    assert.equal(isPublicSuffix(domain), true, domain);
    assert.throws(() => normalizeDomain(domain), /public suffix/i);
  }
});

test("rejects private hosted-service suffixes to avoid tenant-wide blocking", () => {
  for (const domain of ["github.io", "blogspot.com", "appspot.com", "vercel.app"]) {
    assert.equal(isPublicSuffix(domain), true, domain);
    assert.throws(() => normalizeDomain(domain), /public suffix/i);
  }
});

test("allows registrable domains beneath ICANN and private suffixes", () => {
  for (const domain of ["example.com", "example.co.uk", "myblog.github.io", "shop.blogspot.com"]) {
    assert.equal(isPublicSuffix(domain), false, domain);
    assert.equal(normalizeDomain(domain), domain);
  }
});

test("handles PSL wildcard and exception rules", () => {
  assert.equal(isPublicSuffix("a.ck"), true);
  assert.throws(() => normalizeDomain("a.ck"), /public suffix/i);
  assert.equal(isPublicSuffix("www.ck"), false);
  assert.equal(normalizeDomain("www.ck"), "www.ck");
  assert.equal(getPublicSuffixLabelCount("city.kawasaki.jp"), 2);
  assert.equal(isPublicSuffix("city.kawasaki.jp"), false);
  assert.equal(isPublicSuffix("a.kawasaki.jp"), true);
  assert.equal(isPublicSuffix("kawasaki.jp"), false);
});

test("rejects explicit default ports before URL parser normalizes them away", () => {
  assert.throws(() => normalizeDomain("example.com:443"), /port/i);
  assert.throws(() => normalizeDomain("https://example.com:443/"), /port/i);
  assert.throws(() => normalizeDomain("http://example.com:80/"), /port/i);
});

test("normalizes IDNs before applying public-suffix checks", () => {
  const normalized = normalizeDomain("bücher.example");
  assert.match(normalized, /^xn--/);
  assert.equal(isPublicSuffix(normalized), false);
});
