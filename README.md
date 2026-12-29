# NeoX

NeoX is a single Chrome Manifest V3 security extension. The original heuristic prompt-injection scanner remains the core page-analysis engine; browser-security features are integrated into the same extension, settings, storage and popup.

**Product:** NeoX  
**Manifest:** Chrome Manifest V3  
**Version:** 2.0.0  
**Primary branch:** `main`

## Ten-vendor benchmark and build roadmap

The capability benchmark records the ten products selected for NeoX comparison, their common security-suite capabilities, current NeoX coverage and the P0–P3 implementation sequence. See [the vendor benchmark](docs/ANTIVIRUS_VENDOR_BENCHMARK.md) and [the prioritized security roadmap](docs/PRIORITIZED_SECURITY_ROADMAP.md). Product tiers and availability vary by region and platform; NeoX does not claim feature parity before implementation and verification.

## Integrated capabilities

### AI Sentinel — prompt-injection detection
- Retains NeoX's existing hidden-text and instruction-pattern scanner.
- Detects suspicious invisible Unicode and hidden DOM content.
- Retains dynamic DOM monitoring and the original on-page warning/report experience.
- Offers a manual scan from the NeoX popup and returns a capped metadata-only summary.
- Uses heuristic findings; these are not proof that a page is malicious.

### WebGuard — URL indicators
- Local-only URL anomaly analysis.
- Checks embedded URL credentials, punycode, direct IP hosts, unencrypted HTTP, a small set of brand-like hostname labels, deep subdomains and non-standard ports.
- Does not query live threat-intelligence or malware-reputation services.
- A low heuristic score is not a safety guarantee.

### ScamShield — initial scam indicators
- Looks for combinations of urgency and credential/payment pressure in visible page text.
- Reviews password-form destination patterns, including HTTP submission and cross-origin submission.
- Signals are advisory and require broader false-positive/false-negative evaluation.

### User-managed domain blocking
- User-added domains are blocked using Chrome Declarative Net Request rules.
- Add/remove operations are serialized.
- Saved entries and live rules are reconciled at startup and when state is read.
- Recovery paths attempt to roll back partial storage/rule updates.
- Blocking is user-controlled; NeoX does not automatically block sites from heuristic URL scores.

### Download danger alerts
- Records Chrome's own download danger classifications.
- Distinguishes malware-related browser verdicts from uncommon downloads and incomplete scans.
- Does not independently scan downloaded file contents.

### Unified NeoX interface and settings
- One NeoX popup for URL indicators, AI Sentinel findings, blocked domains, download alerts and security events.
- One NeoX Options page controls URL analysis, download alerts and manual page scans.
- Settings and event history are stored locally in the extension profile.

## Important limitations

The NeoX mainline remains a browser-security foundation, not a full antivirus or endpoint security suite. Open draft PR #2 contains an early optional Windows FileGuard / Microsoft Defender bridge prototype, but it is not merged, signed or release-verified. That prototype does not yet provide an authoritative clean/malicious file verdict, quarantine, an independent NeoX malware engine or continuous real-time endpoint scanning.

The capability comparison and staged delivery plan are maintained in [docs/ANTIVIRUS_VENDOR_BENCHMARK.md](docs/ANTIVIRUS_VENDOR_BENCHMARK.md) and [docs/PRIORITIZED_SECURITY_ROADMAP.md](docs/PRIORITIZED_SECURITY_ROADMAP.md).

GitHub Actions now runs Node tests/package and .NET host-protocol tests on Windows and Linux; workflow run #155 passed all three jobs. This still does not represent end-to-end Windows Defender scanning from Chrome.

Current limitations include:
- No live URL/domain reputation or verified threat-intelligence feed.
- No authoritative clean-versus-malicious scan verdict in the current FileGuard prototype.
- No quarantine/restore workflow, independent NeoX malware engine or continuous real-time endpoint protection.
- No system-wide firewall enforcement, VPN or ransomware prevention.
- No parental controls or commercial-grade endpoint detection and response.

Use Chrome's own warnings and established endpoint protection. Do not treat a low NeoX heuristic score as proof that a page or file is safe.

## Install NeoX from source

1. Download the repository's `main` branch as a ZIP, or clone the repository.
2. Extract the ZIP completely.
3. Open `chrome://extensions`.
4. Enable **Developer mode**.
5. Select **Load unpacked**.
6. Select the repository's top-level `NeoX` folder — the one containing `manifest.json`.
7. Pin **NeoX** from Chrome's Extensions menu.

Do not select a nested `files` folder or an empty parent directory.

## Build a clean package

Install Node.js 20 or later, open a terminal in the repository root, and run:

```powershell
npm test
npm run build
```

The clean extension folder is generated at `dist/neox`. It contains only extension runtime files, not backups, demos, docs or tests.

GitHub Actions runs tests and builds this package on pushes to `main` and on pull requests targeting `main`. The workflow uploads a `NeoX-2.0.0` package artifact.

## Repository structure

```text
NeoX/
├── manifest.json
├── background.js
├── content.js
├── popup.html
├── popup.css
├── popup.js
├── options.html
├── options.css
├── options.js
├── security/
│   ├── blocklist-manager.js
│   ├── domain-blocklist.js
│   ├── download-classifier.js
│   ├── scam-analyzer.js
│   └── url-analyzer.js
├── tests/
├── scripts/
│   └── build.mjs
├── docs/
└── .github/workflows/ci.yml
```

Legacy backup files and demo fixtures remain in the source repository for provenance and regression work; they are not included in the clean extension package and are not loaded by the manifest.

## Privacy and security notes

- URL analysis and ScamShield pattern analysis run locally.
- The active-tab URL is read when the popup is open.
- Privileged service-worker messages are accepted only from the exact popup and options page URLs.
- The popup scan bridge returns capped finding metadata rather than full matched page text.
- User blocklist entries, settings and event history are stored in extension-local storage.
- Download event records store the source origin and extension, not downloaded file bytes.
- The content script still runs on HTTP and HTTPS pages for the original AI Sentinel behavior. Its broad page access needs independent review before public distribution.
- No passwords, cookies or session tokens are intentionally collected by the new browser-security modules.

## Development status

See [docs/ROADMAP.md](docs/ROADMAP.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Browser runtime verification, broader detector evaluation and an independent security review remain release gates.
