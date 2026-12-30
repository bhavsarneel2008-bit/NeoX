# NeoX 2.0 Architecture

## Product boundary

NeoX is one Chrome Manifest V3 extension. Its original heuristic prompt-injection scanner remains the page-analysis foundation; URL indicators, initial ScamShield signals, user-controlled domain blocking, Chrome download danger alerts and preferences are integrated into the same extension.

This is not a full antivirus or endpoint protection product.

## Components

- `content.js`: existing AI Sentinel page scanner, mutation monitoring and on-page interface, with a capped popup scan bridge.
- `security/scam-analyzer.js`: local visible-text and password-form pattern analysis.
- `security/url-analyzer.js`: deterministic local URL anomaly checks.
- `security/domain-blocklist.js`: normalized domain validation and Declarative Net Request rule helpers.
- `security/blocklist-manager.js`: injected storage/DNR adapter, serialized updates, reconciliation and rollback paths.
- `security/download-classifier.js`: cautious mapping of Chrome download danger states.
- `background.js`: service worker, storage, blocklist manager, settings validation and download event handling.
- `popup.html/css/js`: unified NeoX dashboard.
- `options.html/css/js`: local user preferences.

## Data flow

1. The popup reads the active tab's URL using the active-tab grant.
2. The service worker locally analyzes the URL if the user has enabled that setting.
3. The user can explicitly add a domain to the DNR blocklist.
4. The service worker serializes blocklist updates and reconciles saved entries with live rules.
5. Chrome download danger states are recorded according to the user's local preference.
6. When local URL analysis is enabled, the service worker analyzes committed top-level HTTP(S) destinations and uses Chrome's redirect qualifiers as context.
7. Navigation events persist only the destination hostname, risk score and bounded signal metadata; full URLs, paths, queries and fragments are not persisted.
8. Chrome's webNavigation API does not provide a reliable intermediate-host redirect list to this monitor. The resulting alert is advisory and does not cancel or block the navigation.
9. The popup can request a manual AI Sentinel/ScamShield page scan.
10. The content script returns capped finding metadata; the new bridge does not return matched page text.
11. The Options page updates validated local settings through the service worker.

## Local storage

- `blockedDomains`: normalized user-managed domains and their rule IDs.
- `securityEvents`: bounded event history (maximum 50 records).
- `unreadDownloadAlerts`: badge count.
- `neoXSettings`: `localUrlAnalysis`, `downloadAlerts` and `pageScanEnabled`.

The new modules do not upload browsing history, full URLs, credentials, page text or downloaded file contents.

## Permissions

- `storage`: local settings, rules and event history.
- `activeTab`: inspect the active tab URL while the popup is open.
- `declarativeNetRequest`: install user-requested domain block rules.
- `downloads`: observe Chrome download danger states.
- `webNavigation`: observe committed main-frame navigation metadata for local analysis. This is a sensitive browsing-activity permission and is governed by the local URL analysis setting.

The original AI Sentinel content script remains matched to HTTP and HTTPS pages. That page access is required for its existing behavior and needs review before public store release.

## Limitations

- Local URL scoring is not live reputation checking.
- ScamShield uses heuristic pattern combinations and is not a verified scam classifier.
- Chrome download states are not an independent NeoX file scan.
- No Windows native messaging host, local antivirus scanner, firewall integration, VPN or ransomware protection is included.
- Detector false-positive/false-negative rates have not been established on an independent dataset.
