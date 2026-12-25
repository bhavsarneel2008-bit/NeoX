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
