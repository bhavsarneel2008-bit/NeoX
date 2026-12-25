import test from "node:test";
import assert from "node:assert/strict";
import { classifyDownloadDanger } from "../security/download-classifier.js";

test("known-malicious URL and content states are critical", () => {
  assert.equal(classifyDownloadDanger("url").severity, "critical");
  assert.equal(classifyDownloadDanger("content").severity, "critical");
});

test("uncommon downloads are suspicious but not confirmed malware", () => {
  const result = classifyDownloadDanger("uncommon");
  assert.equal(result.level, "suspicious");
  assert.match(result.message, /not a malware confirmation/i);
});

test("scan failures are review states rather than malware verdicts", () => {
  for (const danger of ["blockedTooLarge", "blockedScanFailed", "deepScannedFailed"]) {
    const result = classifyDownloadDanger(danger);
    assert.equal(result.level, "review");
    assert.match(result.message, /not.*malicious|unverified|incomplete scan/i);
  }
});

test("Chrome safe and in-progress states do not produce danger alerts", () => {
  for (const danger of ["safe", "deepScannedSafe", "asyncScanning", "asyncLocalPasswordScanning", "allowlistedByPolicy"]) {
    assert.equal(classifyDownloadDanger(danger), null);
  }
});

test("user-accepted dangerous downloads remain explicitly marked", () => {
  const result = classifyDownloadDanger("accepted");
  assert.equal(result.level, "accepted");
  assert.equal(result.severity, "high");
  assert.match(result.message, /does not make the file safe/i);
});

test("unknown statuses are ignored rather than guessed", () => {
  assert.equal(classifyDownloadDanger("futureUnknownState"), null);
  assert.equal(classifyDownloadDanger(null), null);
});
