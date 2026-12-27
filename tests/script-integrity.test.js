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
    "security/public-suffix-rules.js",
    "security/blocklist-manager.js",
    "security/trusted-origins.js",
    "security/message-policy.js",
    "security/scam-analyzer.js",
    "security/browser-guard.js",
    "security/navigation-monitor.js"
  ]) {
    assert.doesNotThrow(() => checkSyntax(path), path + " must parse");
  }
});

test("background module dependencies exist", () => {
  const source = read("background.js");
  const imports = [
    "./security/url-analyzer.js",
    "./security/download-classifier.js",
    "./security/blocklist-manager.js",
    "./security/navigation-monitor.js"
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

test("background runtime helpers are defined before they are used", () => {
  const source = read("background.js");
  assert.ok(source.includes("async function appendEvent("));
  assert.ok(source.includes("async function updateDangerBadge("));
  assert.ok(source.indexOf("async function appendEvent(") < source.indexOf("async function addBlockedDomain("));
  assert.ok(source.indexOf("async function updateDangerBadge(") < source.indexOf("async function handleDangerousDownload("));
});

test("user preferences are validated and enforced", () => {
  const background = read("background.js");
  const content = read("content.js");
  assert.ok(background.includes('case "NEOX_UPDATE_SETTINGS"'));
  assert.ok(background.includes("localUrlAnalysis"));
  assert.ok(background.includes("downloadAlerts"));
  assert.ok(background.includes("pageScanEnabled"));
  assert.ok(content.includes('stored.neoXSettings?.pageScanEnabled === false'));
  assert.ok(content.includes('message?.type !== "NEOX_SCAN_PAGE"'));
});

test("build script packages only runtime files", () => {
  const source = read("scripts/build.mjs");
  assert.ok(source.includes('const output = join(root, "dist", "neox")'));
  assert.ok(source.includes('manifest.json'));
  assert.ok(source.includes('security/blocklist-manager.js'));
  assert.ok(source.includes("manifest-referenced file"));
  assert.ok(source.includes("Development-only files"));
});

test("NeoX branding is unified across the extension and package", () => {
  const manifest = JSON.parse(read("manifest.json"));
  const pkg = JSON.parse(read("package.json"));
  const popup = read("popup.html");
  const options = read("options.html");
  const build = read("scripts/build.mjs");
  assert.equal(manifest.name, "NeoX");
  assert.equal(pkg.name, "neox");
  assert.ok(popup.includes("<title>NeoX</title>"));
  assert.ok(options.includes("<title>NeoX Settings</title>"));
  assert.ok(build.includes('join(root, "dist", "neox")'));
  assert.ok(!popup.includes("NeoX Shield"));
  assert.ok(!options.includes("NeoX Shield"));
});

test("CI is configured to release from main, not a standalone product branch", () => {
  const workflow = read(".github/workflows/ci.yml");
  assert.ok(workflow.includes("      - main"));
  assert.ok(workflow.includes("pull_request:"));
  assert.ok(!workflow.includes("neox/2.0-foundation"));
  assert.ok(workflow.includes("NeoX-2.0.0"));
});

test("release package includes transitive policy data and legal notices", () => {
  const build = read("scripts/build.mjs");
  assert.ok(build.includes('"security/public-suffix-rules.js"'));
  assert.ok(build.includes('"security/trusted-origins.js"'));
  assert.ok(build.includes('"LICENSES/MPL-2.0.txt"'));
  assert.ok(build.includes('"THIRD_PARTY_NOTICES.md"'));
  assert.ok(read("security/domain-blocklist.js").includes('./public-suffix-rules.js'));
});

test("content script does not use HTML parsing sinks for UI construction", () => {
  const content = read("content.js");
  for (const sink of [".innerHTML", ".outerHTML", "insertAdjacentHTML(", "document.write("]) {
    assert.equal(content.includes(sink), false, "Forbidden content-script HTML sink: " + sink);
  }
  assert.ok(content.includes("document.createElementNS(namespace, \"svg\")"));
  assert.ok(content.includes("badgeCount.textContent = \"0\""));
});

test("security UI and scanner hardening invariants remain present", () => {
  const content = read("content.js");
  assert.ok(content.includes('attachShadow({ mode: "closed" })'));
  assert.ok(content.includes('"pointer-events": "none"'));
  assert.ok(content.includes('host.style.setProperty(property, value, "important")'));
  assert.ok(content.includes('pointerEvents: "auto"'));
  assert.ok(content.includes("uiHostGuard"));
  assert.ok(!/(?:localStorage|sessionStorage)\\.(?:getItem|setItem|removeItem)/.test(content));
  assert.ok(content.includes("MAX_SCAN_ELEMENTS = 6000"));
  assert.ok(content.includes("MAX_TEXT_PER_ELEMENT = 8192"));
  assert.ok(content.includes("MAX_ANCESTOR_DEPTH = 100"));
});

test("message policy module is used by the live background handler and packaged", () => {
  const background = read("background.js");
  const build = read("scripts/build.mjs");
  assert.ok(background.includes('from "./security/message-policy.js"'));
  assert.ok(background.includes("isTrustedExtensionSender(sender, chrome.runtime.id)"));
  assert.ok(build.includes('"security/message-policy.js"'));
});

test("bounded ScamShield collection and mutation processing stay enforced", () => {
  const content = read("content.js");
  assert.ok(content.includes("MAX_SCAM_TEXT_NODES = 1200"));
  assert.ok(content.includes("MAX_SCAM_TEXT_CHARS = 30000"));
  assert.ok(content.includes("MAX_SCAM_FORMS = 100"));
  assert.ok(content.includes("MAX_OBSERVER_MUTATIONS = 500"));
  assert.ok(content.includes("MAX_MUTATION_NODES = 64"));
  assert.ok(content.includes("collectBoundedPageText"));
});

test("navigation protection is active in the live content script", () => {
  const content = read("content.js");
  const build = read("scripts/build.mjs");
  const options = read("options.js");
  const manifest = JSON.parse(read("manifest.json"));
  const scripts = manifest.content_scripts.flatMap((entry) => entry.js || []);
  assert.ok(scripts.indexOf("security/browser-guard.js") < scripts.indexOf("content.js"));
  assert.ok(build.includes('"security/browser-guard.js"'));
  assert.ok(content.includes("browserGuard.inspectLinkTarget"));
  assert.ok(content.includes("browserGuard.inspectFormSubmission"));
  assert.ok(content.includes("handleProtectedLinkClick"));
  assert.ok(content.includes("handleProtectedFormSubmit"));
  assert.ok(content.includes('document.addEventListener("click", handleProtectedLinkClick, true)'));
  assert.ok(content.includes('document.addEventListener("submit", handleProtectedFormSubmit, true)'));
  assert.ok(content.includes("description.textContent = message"));
  assert.ok(options.includes("navigationProtection"));
});

test("main-frame navigation monitor is permissioned, wired and packaged", () => {
  const manifest = JSON.parse(read("manifest.json"));
  const background = read("background.js");
  const build = read("scripts/build.mjs");
  assert.ok(manifest.permissions.includes("webNavigation"));
  assert.ok(background.includes('from "./security/navigation-monitor.js"'));
  assert.ok(background.includes("chrome.webNavigation?.onCommitted"));
  assert.ok(background.includes("ensureDefaults()"));
  assert.ok(background.includes("localUrlAnalysisEnabled"));
  assert.ok(build.includes('"security/navigation-monitor.js"'));
});

test("navigation protection preference is initialized and live-updated", () => {
  const content = read("content.js");
  const background = read("background.js");
  assert.ok(content.includes("let navigationProtectionEnabled = true"));
  assert.ok(content.includes('result.neoXSettings?.navigationProtection !== false'));
  assert.ok(content.includes("changes.neoXSettings.newValue?.navigationProtection !== false"));
  assert.ok(background.includes('navigationProtection: existingSettings.navigationProtection !== false'));
  assert.ok(background.includes('"navigationProtection"'));
});

test("link approval is bound to the exact inspected href", () => {
  const content = read("content.js");
  assert.ok(content.includes("approvedAnchors.get(anchor)"));
  assert.ok(content.includes("approved.expiresAt >= Date.now()"));
  assert.ok(content.includes("approved.href === rawHref"));
  assert.ok(content.includes("approved.target === rawTarget"));
  assert.ok(content.includes('anchor.getAttribute("href") !== rawHref'));
});

test("password form checks use submitter-specific formaction and formmethod", () => {
  const content = read("content.js");
  assert.ok(content.includes("submitter?.formAction"));
  assert.ok(content.includes("submitter?.formMethod"));
  assert.ok(content.includes("approved.expiresAt >= Date.now()"));
  assert.ok(content.includes("approved.actionUrl === actionUrl"));
  assert.ok(content.includes("approved.method === method"));
  assert.ok(content.includes("currentActionUrl !== actionUrl"));
  assert.ok(content.includes("form.requestSubmit(submitter)"));
});
