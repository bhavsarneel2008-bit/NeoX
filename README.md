# NeoX 2.0 — NeoX Shield

NeoX is evolving from a browser-side prompt-injection detector into a modular, local-first browser security platform, with a separately engineered Windows companion planned for later phases.

**Current branch:** `neox/2.0-foundation`  
**Extension format:** Chrome Manifest V3  
**Current release status:** Development foundation — not a full antivirus product.

## What is implemented in this branch

### Existing AI Sentinel prototype
The original content script is retained. It includes heuristic detection for hidden instruction-like text, suspicious invisible Unicode, dynamic DOM rescanning, an on-page warning interface, trusted-origin UI suppression and forensic report generation.

The NeoX popup can now request an on-device page scan and display a limited summary of finding categories and heuristic scores. Page text is not copied into the popup event history.

This scanner is heuristic and does not prove that a webpage is malicious. Its false-positive and false-negative rates have not yet been measured on an independent dataset.

### NeoX Shield foundation
- Manifest V3 background service worker.
- Local-only URL anomaly analysis.
- Signals for embedded URL credentials, punycode hostnames, direct IP hosts, unencrypted HTTP, certain brand-like hostname patterns, deep subdomains and non-standard ports.
- User-managed domain blocklist implemented with persistent Declarative Net Request dynamic rules.
- Chrome download danger-state event logging, including initial and subsequent danger states.
- Popup showing the active website's local URL assessment, AI Sentinel scan results, user-managed block rules and recent security events.
- Bounded local event history.
- Automated Node tests and a GitHub Actions workflow.

## Important limitations

This branch does **not** yet provide:
- Live URL or domain reputation checks.
- A confirmed phishing or malware database.
- AI-based scam classification.
- File-content antivirus scanning.
- A Windows native companion.
- Microsoft Defender scan orchestration.
- System-wide firewall enforcement.
- VPN functionality.
- Ransomware prevention.
- Parental controls.
- Commercial-grade threat intelligence.

A low local URL score does not mean a website is safe. The analyzer is a small heuristic feature and must not be used as a substitute for browser warnings or an established antivirus product.

Download events record Chrome's own danger classifications. NeoX does not independently scan the downloaded file contents.

## Install from source

1. Download the `neox/2.0-foundation` branch as a ZIP, or clone that branch.
2. Extract the ZIP completely.
3. Open `chrome://extensions`.
4. Enable **Developer mode**.
5. Select **Load unpacked**.
6. Select the NeoX repository's top-level folder — the folder that directly contains `manifest.json`.
7. Pin NeoX Shield from Chrome's Extensions menu and open its popup.

Do not select a nested `files` folder unless that folder itself contains the extension's root `manifest.json`.

## Run all automated tests

Install Node.js 20 or later, open a terminal in the repository root, and run:

```powershell
npm test
```

GitHub Actions runs this test suite on pushes to `main` and `neox/2.0-foundation`, and on pull requests targeting `main`.

## Project structure

```text
NeoX/
├── manifest.json
├── background.js
├── content.js
├── popup.html
├── popup.css
├── popup.js
├── security/
│   └── url-analyzer.js
├── tests/
│   ├── manifest.test.js
│   └── url-analyzer.test.js
├── docs/
│   ├── ARCHITECTURE.md
│   ├── ROADMAP.md
│   └── THREAT_MODEL.md
├── .github/workflows/ci.yml
├── demo.html
├── package.json
└── README.md
```

Legacy `*.backup*` files and demo fixtures are retained in the repository for now; they are not loaded by the new manifest.

## Security and privacy notes

- URL analysis runs locally and does not make network requests.
- The active-tab URL is read when the user opens the popup.
- User blocklist entries and event history are stored in extension-local storage.
- Download event history records the source origin and file extension, not file contents.
- The content script still runs on HTTP and HTTPS pages to preserve the existing AI Sentinel behavior. This broad page access requires further review before public distribution.
- The AI Sentinel popup bridge returns only a capped summary of findings. The original content script itself still needs an independent security review.
- No passwords, cookies, session tokens or page contents are intentionally transmitted by the new foundation.

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md) for implementation status and remaining work.
