# NeoX Security 2.0

NeoX is a local-first Chrome browser-security extension. Version 2.0 replaces the original single-script prototype with a modular Manifest V3 foundation.

## What works in this branch

- Local URL and hostname heuristics, including punycode and selected brand-lookalike signals.
- Detection of suspicious AI-directed instructions and invisible Unicode control characters in page text.
- Visibility-aware analysis for hidden page content.
- Password-form transport warnings without reading field values.
- A caution signal when visible link text contains a hostname that differs from its destination.
- MutationObserver-driven rescanning with debounce and node limits.
- A Shadow DOM warning surface isolated from ordinary page styling.
- Download metadata monitoring and warnings for executable or macro-capable file types.
- User-managed domain blocking using Manifest V3 declarativeNetRequest.
- Local security activity dashboard, local JSON export and locally stored findings.
- Automated tests for the pure detection core.

## Important limitations

NeoX 2.0 in this branch is a **browser security foundation**, not a complete antivirus suite.

It does not currently scan downloaded file contents, replace or disable Microsoft Defender, provide kernel-level or system-wide ransomware protection, manage Windows Firewall rules, provide a VPN or encrypt all device traffic, query an external malicious URL reputation database, or guarantee that a page with no findings is safe.

Download warnings currently use Chrome metadata and file-type indicators only. They are not antivirus scan results. See SECURITY.md.

## Install from GitHub

1. Download the ZIP for the neox-2.0-foundation branch, or clone that branch.
2. Extract the archive.
3. Open chrome://extensions.
4. Enable Developer mode.
5. Select **Load unpacked**.
6. Select the extracted NeoX repository folder containing manifest.json at its root.

If Chrome cannot see manifest.json, make sure you selected the actual repository folder rather than its parent folder or a nested documentation folder.

The extension requires access to webpages to perform its browser analysis. Chrome does not permit extensions to inspect protected browser pages such as chrome:// pages and some store pages.

## Use

- Open the NeoX toolbar button to inspect the current page's locally detected signals.
- Use **Block this domain** only when you intentionally want to block that hostname and its subdomains.
- Open the security dashboard to review stored activity, download metadata and blocked domains.
- Remove a domain rule from the dashboard when it is no longer needed.

## Run tests

Node.js 18 or newer: run npm test from the repository root. No build step is required for the unpacked Chrome extension.

## Architecture

- manifest.json — Manifest V3 configuration.
- security-core.js — Pure detection and normalization functions.
- content.js — Bounded DOM inspection and page warning surface.
- service-worker.js — Local event storage, download monitoring and user-managed DNR rules.
- popup.html, popup.css, popup.js — Compact toolbar interface.
- dashboard.html, dashboard.css, dashboard.js — Security activity and domain management.
- tests/ — Pure detection-core tests.

## Roadmap

1. Broaden the detection corpus and validate precision/recall against benign and adversarial fixtures.
2. Add a provider abstraction and backend-mediated reputation lookup with documented licensing and privacy controls.
3. Build a separately installed Windows companion for documented Microsoft Defender and Windows Security integration.
4. Add a native file-scanning workflow only after the companion, consent model, quarantine design and recovery path are independently reviewed.
5. Run browser compatibility, performance, privacy and security testing before claiming production readiness.

NeoX does not claim parity with commercial endpoint security products. The goal is to build measurable, independently verifiable protection in stages.
