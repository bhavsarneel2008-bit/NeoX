# NeoX Security Model

## Current protection boundary

NeoX 2.0 is a browser extension. It performs local page-signal analysis, monitors download metadata exposed by Chrome, and applies user-managed domain block rules through Manifest V3 declarativeNetRequest.

It is not currently a Windows antivirus engine, firewall, VPN, filesystem monitor, ransomware prevention driver, or cloud malware reputation service.

## Data handling

- Page inspection is performed locally in the content script.
- The extension stores bounded finding summaries in chrome.storage.local.
- It does not collect password field values, cookies, authentication tokens, or complete form submissions.
- No page content is sent to a NeoX-operated server.
- Download records store a basename, extension, source hostname, browser danger status, and limited finding summaries. Absolute local file paths are not stored.
- The user may export or clear locally stored reports.

## Detection limitations

Heuristic findings are indicators, not proof of compromise. Lookalike-domain and form-action checks can produce false positives. The extension does not query a remote threat-intelligence provider in this release. An empty finding list is not a guarantee that a website is safe.

## Blocking behavior

Only domains explicitly added by the user are blocked. Rules apply to main-frame and sub-frame navigation and may affect legitimate subdomains. The user can remove each rule from the dashboard. No default global blocklist is shipped.

## Future Windows companion

A separate Windows companion is required for file-content scanning, native antivirus status reporting, and operating-system security integration. Such integration must use documented Windows interfaces, strict native-messaging schemas, least privilege, explicit approval for remediation, and independent security review.

## Reporting vulnerabilities

Do not submit live malware or sensitive personal data in issue reports. Provide a minimal reproduction, affected version, impact, and logs with secrets and personal information removed.
