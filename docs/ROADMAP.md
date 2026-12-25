# NeoX 2.0 Roadmap and Capability Register

This document distinguishes implemented code from planned work. A checked item should be changed to verified only after the stated evidence exists.

## Phase 0 — Repository and architecture

- [x] Inspect current repository tree and Manifest V3 configuration.
- [x] Preserve the original prompt-injection scanner as the starting AI Sentinel module.
- [x] Create a separate development branch.
- [x] Add architecture and threat-model documents.
- [ ] Complete independent security review of the legacy content script.
- [ ] Remove or archive obsolete backup files after reviewing provenance and release impact.

## Phase 1 — Browser foundation

| Capability | Status | Evidence / limitation |
|---|---|---|
| Manifest V3 service worker | Implemented, CI syntax-verified; Chrome runtime verification pending | `background.js` |
| Local URL heuristic analysis | Implemented and unit-tested; Chrome behavior verification pending | `security/url-analyzer.js` |
| User-managed domain blocking | Implemented and manager-tested; Chrome behavior verification pending | `security/blocklist-manager.js` |
| Chrome download danger-state history | Implemented and classifier-tested; Chrome event verification pending | `security/download-classifier.js` and `background.js` |
| NeoX Shield popup and options page | Implemented, scripts CI-checked; Chrome UI verification pending | `popup.html/css/js`, `options.html/css/js` |
| Bounded local event history and settings | Implemented, API behavior runtime verification pending | Chrome local storage |
| Architecture documentation | Implemented | `docs/ARCHITECTURE.md` |
| Threat model | Implemented | `docs/THREAT_MODEL.md` |

## Phase 2 — Threat intelligence and advanced browser protection

- [ ] Provider abstraction for URL reputation.
- [ ] Commercial-use-compatible reputation provider configuration where applicable.
- [ ] Threat feed signature and freshness validation.
- [ ] Phishing and fake login detection.
- [ ] Public Suffix List-based registrable-domain analysis.
- [ ] Expanded brand impersonation analysis with maintained data.
- [x] Initial local ScamShield heuristics for urgency/credential/payment pressure and password-form destinations (advisory only; broader evaluation still required).
- [ ] Better redirect and navigation protection.
- [ ] PrivacyGuard with configurable tracker rules.
- [ ] CredentialGuard without password collection.
- [ ] AI Sentinel regression tests and false-positive dataset.
- [ ] Open Shadow DOM analysis.
- [ ] Safe download metadata and file reputation checks.

## Phase 3 — Windows companion

- [ ] Native Messaging host with a strict message schema.
- [ ] Host identity and extension-origin verification.
- [ ] Read-only Windows Defender posture reporting.
- [ ] Read-only Windows Firewall posture reporting.
- [ ] Supported Microsoft Defender scan requests with explicit user action.
- [ ] Local file scanning integration and actual results.
- [ ] Safe quarantine workflow.
- [ ] Signed Windows installer and update strategy.

## Phase 4 — Advanced protection

- [ ] DeviceHealth.
- [ ] RansomGuard integration with Windows security controls.
- [ ] NetworkGuard.
- [ ] FamilyGuard.
- [ ] Multi-device settings and policy architecture.
- [ ] Optional VPN integration (not a browser extension VPN claim).

## Phase 5 — Release gates

- [x] Run Node unit tests in GitHub Actions.
- [x] Build and upload a clean extension package in GitHub Actions.
- [ ] Install unpacked extension in a clean Chrome profile and verify runtime behavior.
- [ ] Install unpacked extension in a clean Chrome profile.
- [ ] Test user-managed block and unblock.
- [ ] Verify download danger-state event handling.
- [ ] Verify existing prompt-injection scanner regression behavior.
- [ ] Audit all extension permissions and content-script data handling.
- [ ] Test service-worker suspension and restart.
- [ ] Test malformed popup messages and invalid domains.
- [ ] Run static analysis and dependency audit.
- [ ] Measure performance and false-positive rates.
- [ ] Complete independent security review.
- [ ] Publish a release only after all release blockers are resolved.

## Release policy

Do not describe NeoX as a full antivirus, endpoint detection and response product, VPN or ransomware protection suite until those capabilities are implemented, integrated and independently verified.
