# NeoX 2.0 Roadmap

This roadmap tracks the integrated NeoX Chrome extension and its future Windows companion. Implemented means code and automated tests exist; browser runtime verification is tracked separately.

## Phase 0 — Unified NeoX product

- [x] Preserve the original AI Sentinel prompt-injection scanner as the core.
- [x] Integrate URL analysis, ScamShield signals, download alerts and user-managed domain blocking into the same extension.
- [x] Use a single NeoX identity, manifest, popup, settings page, storage namespace and package.
- [x] Add architecture and threat-model documentation.
- [x] Add Node.js tests and GitHub Actions checks.
- [x] Add a clean extension build at `dist/neox`.
- [ ] Complete an independent security review of the legacy content script and on-page UI.

## Phase 1 — Browser foundation

| Capability | Status | Evidence / limitation |
|---|---|---|
| Manifest V3 service worker | Implemented; CI syntax-verified, Chrome runtime verification pending | `background.js` |
| Existing AI Sentinel | Retained and popup-integrated; browser regression verification pending | `content.js` |
| Local URL indicators | Implemented and unit-tested; heuristic only | `security/url-analyzer.js` |
| Initial ScamShield indicators | Implemented and unit-tested; advisory patterns only | `security/scam-analyzer.js` |
| User-managed domain blocking | Implemented and manager-tested; Chrome DNR runtime verification pending | `security/blocklist-manager.js` |
| Chrome download danger-state alerts | Implemented and classifier-tested; no independent file scan | `security/download-classifier.js` |
| Unified NeoX popup and options | Implemented; Chrome UI verification pending | `popup.*`, `options.*` |
| Local settings and bounded event history | Implemented; browser runtime verification pending | Chrome local storage |
| Clean extension packaging | Implemented and GitHub Actions-verified | `scripts/build.mjs` |
| Main-frame navigation risk alerts | Integrated, unit/integration-tested; committed destination only; advisory, no navigation blocking | `security/navigation-monitor.js`, `background.js` |

## Phase 2 — Stronger browser protection

- [ ] Live URL/domain reputation provider abstraction.
- [ ] Maintained threat feeds with signature and freshness validation.
- [ ] Public Suffix List-based registered-domain parsing.
- [ ] Stronger phishing and fake-login detection with measured false-positive rates.
- [ ] Broader ScamShield evaluation and evidence-backed classifiers.
- [ ] AI Sentinel regression corpus, false-positive/false-negative evaluation and open Shadow DOM coverage.
- [x] Local main-frame destination risk alerts using Chrome redirect qualifiers (advisory; no navigation cancellation and no intermediate-host attribution).
- [ ] Navigation interception/blocking and expanded redirect-chain inspection, subject to a browser-supported design and false-positive safety review.
- [ ] Configurable tracker and privacy rules.
- [ ] Safe download reputation checks.
- [ ] Browser runtime tests across supported Chrome versions.

## Phase 3 — Windows companion

- [ ] Native Messaging host with strict message schema and origin verification.
- [ ] Read-only Windows Defender and Firewall posture reporting.
- [ ] User-authorized Microsoft Defender scan orchestration.
- [ ] Local file scanning with real scan results.
- [ ] Safe quarantine workflow.
- [ ] Signed Windows installer and update strategy.

## Phase 4 — Advanced device protection

- [ ] DeviceHealth.
- [ ] Ransomware protection integration using supported Windows security controls.
- [ ] NetworkGuard and firewall integration.
- [ ] FamilyGuard.
- [ ] Multi-device settings and policy architecture.
- [ ] Optional VPN integration, implemented and labelled as a separate network component.

## Release gates

- [ ] Install the merged `main` branch in a clean Chrome profile.
- [ ] Verify original AI Sentinel behavior against the retained demo/regression cases.
- [ ] Verify popup, options, URL analysis and settings toggles.
- [ ] Verify block/unblock and DNR persistence after service-worker restart.
- [ ] Verify Chrome download danger-state handling.
- [ ] Audit message validation, permissions, storage and content-script behavior.
- [ ] Run dependency and static security audits.
- [ ] Measure performance and detector false-positive/false-negative rates.
- [ ] Complete independent security review.

## Product claims

NeoX 2.0 is an integrated browser-security foundation, not a full antivirus or endpoint security product. Do not claim independent file scanning, system-wide firewall enforcement, VPN, ransomware prevention, or Windows Defender integration until those capabilities are implemented and verified.
