# NeoX 2.0 Foundation Architecture

## Current implemented boundary

This development branch adds a browser-side security foundation. It does not yet constitute a full antivirus product.

- Manifest V3 service worker coordinates extension messages and browser APIs.
- Local URL analysis is a deterministic heuristic module with no network calls.
- User-managed domain blocking is implemented with Chrome Declarative Net Request dynamic rules.
- Download alerts record Chrome's own download danger classifications.
- The existing content script remains the AI Sentinel prototype and is not replaced by this increment.

## Data flow

1. The popup reads the active tab URL using the temporary active-tab grant.
2. The popup requests analysis from the extension service worker.
3. The service worker calls the pure local URL analyzer.
4. The popup displays the returned signals and limitations.
5. A user may explicitly add a domain to the local blocklist.
6. The service worker validates the domain and installs a dynamic network-blocking rule.
7. Chrome download danger-state changes are recorded as local security events.

## Storage

- \`blockedDomains\`: user-managed domains and their DNR rule IDs.
- \`securityEvents\`: bounded local event history (maximum 50 records).
- \`unreadDownloadAlerts\`: local count used for the extension badge.
- \`neoXSettings\`: future-ready local settings object.

No browsing history, full URLs, credentials, page contents or downloaded file contents are uploaded by this foundation.

## Deliberate limitations

- URL analysis is not threat-intelligence reputation checking.
- No live phishing, malware or scam database is configured.
- Download monitoring uses Chrome's danger classification; it does not scan file bytes.
- No Windows native messaging host is included yet.
- No system-wide antivirus, firewall enforcement, VPN or ransomware prevention is claimed.
- The current prompt-injection content script remains a proof-of-concept and needs separate regression and security testing.

## Permission rationale

- \`storage\`: local settings, user block rules and event history.
- \`activeTab\`: inspect the URL of the tab when the user opens the popup.
- \`declarativeNetRequest\`: install user-requested domain block rules.
- \`downloads\`: observe Chrome's download danger-state events.

The existing content script still matches all HTTP/HTTPS pages. This broad access is needed by its current behavior and should be reviewed before any public store release.
