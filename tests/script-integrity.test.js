import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import { execFileSync } from "node:child_process";

const root = process.cwd();
const read = (path) => readFileSync(resolve(root, path), "utf8");

function checkSyntax(path) {
  execFileSync(process.execPath, ["--check", resolve(root, path)], { stdio: "pipe" });
}

test("all browser-facing JavaScript and security modules parse", () => {
  for (const path of [
    "popup.js",
    "options.js",
    "content.js",
    "background.js",
    "security/url-analyzer.js",
    "security/download-classifier.js",
    "security/domain-blocklist.js",
    "security/blocklist-manager.js",
    "security/scam-analyzer.js"
  ]) {
    assert.doesNotThrow(() => checkSyntax(path), path + " must parse");
  }
});

test("background module dependencies exist", () => {
  const source = read("background.js");
  const imports = [
    "./security/url-analyzer.js",
    "./security/download-classifier.js",
    "./security/blocklist-manager.js"
  ];
  for (const modulePath of imports) {
    assert.ok(source.includes('from "' + modulePath + '"'), "Missing import: " + modulePath);
    assert.ok(existsSync(resolve(root, modulePath)), "Missing background dependency: " + modulePath);
  }
});

test("background state response uses the reconciled list", () => {
  const source = read("background.js");
  assert.ok(source.includes("const reconciledDomains = await blocklistManager.reconcile();"));
  assert.ok(source.includes("blockedDomains: reconciledDomains"));
  assert.ok(!source.includes("reconcileBlockedDomains"));
});
