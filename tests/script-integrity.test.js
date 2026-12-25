import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";

const root = process.cwd();
const read = (path) => readFileSync(resolve(root, path), "utf8");

function parseClassicScript(path) {
  const source = read(path);
  assert.doesNotThrow(() => new Function(source), path + " must parse as JavaScript");
}

function parseModuleWithoutExecution(path) {
  let source = read(path);
  source = source.replace(/^import\\s+.*?from\\s+["'][^"']+["'];?\\s*$/gm, "");
  source = source.replace(/^export\\s+(?=(?:function|const|class)\\b)/gm, "");
  assert.doesNotThrow(() => new Function(source), path + " must parse as JavaScript");
}

test("all browser-facing JavaScript parses", () => {
  parseClassicScript("popup.js");
  parseClassicScript("content.js");
  parseClassicScript("security/scam-analyzer.js");
  parseModuleWithoutExecution("background.js");
  parseModuleWithoutExecution("security/url-analyzer.js");
  parseModuleWithoutExecution("security/download-classifier.js");
  parseModuleWithoutExecution("security/domain-blocklist.js");
});

test("background module dependencies exist", () => {
  const source = read("background.js");
  const imports = [...source.matchAll(/^import\\s+.*?from\\s+["']([^"']+)["'];?$/gm)];
  assert.ok(imports.length >= 4, "Expected modular security imports in background.js");
  for (const match of imports) {
    const modulePath = match[1];
    assert.ok(modulePath.startsWith("./"), "Only local modules are expected");
    assert.ok(existsSync(resolve(root, modulePath)), "Missing background dependency: " + modulePath);
  }
});
