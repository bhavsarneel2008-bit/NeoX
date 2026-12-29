import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";

const root = process.cwd();
const manifest = JSON.parse(readFileSync(resolve(root, "manifest.json"), "utf8"));

test("Manifest V3 identifies the existing NeoX product", () => {
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.name, "NeoX");
  assert.equal(manifest.version, "2.0.0");
  assert.equal(manifest.action.default_popup, "popup.html");
  assert.equal(manifest.action.default_title, "Open NeoX");
});

test("declared extension files exist", () => {
  assert.ok(existsSync(resolve(root, manifest.background.service_worker)));
  assert.ok(existsSync(resolve(root, manifest.action.default_popup)));
  for (const script of manifest.content_scripts.flatMap((entry) => entry.js || [])) {
    assert.ok(existsSync(resolve(root, script)), "Missing content script: " + script);
  }
});

test("required permissions for NeoX browser protections are declared", () => {
  for (const permission of ["storage", "activeTab", "declarativeNetRequest", "downloads"]) {
    assert.ok(manifest.permissions.includes(permission), "Missing permission: " + permission);
  }
});

test("content script scope is restricted to HTTP and HTTPS patterns", () => {
  const matches = manifest.content_scripts.flatMap((entry) => entry.matches || []);
  assert.ok(matches.includes("http://*/*"));
  assert.ok(matches.includes("https://*/*"));
  assert.ok(!matches.includes("<all_urls>"));
});

test("ScamShield analyzer loads before the page content script", () => {
  const entry = manifest.content_scripts.find((item) => (item.js || []).includes("content.js"));
  assert.ok(entry);
  assert.ok(entry.js.indexOf("security/scam-analyzer.js") < entry.js.indexOf("content.js"));
  assert.ok(existsSync(resolve(root, "security/scam-analyzer.js")));
});

test("NeoX options page is declared and all assets exist", () => {
  assert.equal(manifest.options_ui.page, "options.html");
  assert.equal(manifest.options_ui.open_in_tab, true);
  for (const path of ["options.html", "options.css", "options.js"]) {
    assert.ok(existsSync(resolve(root, path)), "Missing options asset: " + path);
  }
});

test("extension pages have a restrictive, valid extension CSP", () => {
  assert.equal(
    manifest.content_security_policy.extension_pages,
    "script-src 'self'; object-src 'self';"
  );
});

test("popup and options pages use external scripts and no inline event handlers", () => {
  for (const path of ["popup.html", "options.html"]) {
    const html = readFileSync(resolve(root, path), "utf8");
    assert.equal((html.match(/<script(?![^>]*\bsrc=)[^>]*>/gi) || []).length, 0, path);
    assert.equal((html.match(/\son[a-z]+\s*=/gi) || []).length, 0, path);
    assert.ok(html.includes(path === "popup.html" ? 'src="popup.js"' : 'src="options.js"'));
  }
});

test("extension pages use the documented minimum Manifest V3 CSP", () => {
  assert.equal(
    manifest.content_security_policy.extension_pages,
    "script-src 'self'; object-src 'self';"
  );
});

test("navigation monitoring permission and runtime asset are declared", () => {
  assert.ok(manifest.permissions.includes("webNavigation"));
  assert.ok(existsSync(resolve(root, "security/navigation-monitor.js")));
});
