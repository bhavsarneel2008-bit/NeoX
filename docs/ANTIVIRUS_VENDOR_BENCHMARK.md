# NeoX — Ten-Vendor Antivirus Capability Benchmark

**Benchmark set supplied by the product owner:** Bitdefender Total Security / Antivirus Plus; Malwarebytes Premium; Norton 360; ESET HOME Security / Security Ultimate; McAfee+ Premium / Total Protection; Microsoft Defender Antivirus; F-Secure Total; Surfshark Antivirus / Surfshark One; TotalAV; Kaspersky Premium.  
**Reference date:** 30 December 2026  
**Purpose:** Translate the selected commercial-suite feature set into an honest, prioritized NeoX capability plan. This is a product-capability comparison, not a claim that the ten products have identical packages, are available in every country, or hold a fixed ranking.

> **Important:** Features vary by subscription tier, operating system, sales region and product version. The links below are vendor-owned product/support pages. Verify the actual India/Windows entitlement and current licence terms before designing an integration around a paid feature. Independent lab scores are time- and version-specific; they are not treated as permanent product properties or as a NeoX performance target.

> **NeoX implementation note (30 December 2026):** `main` still contains the browser-only baseline. Open draft [PR #2](https://github.com/bhavsarneel2008-bit/NeoX/pull/2) contains an early Windows FileGuard / Microsoft Defender native-host prototype. It can query selected Defender posture fields and request a custom scan of a completed Chrome download, but the scan result is intentionally `unknown` / `completed_unverified` for ambiguous Defender exit codes. This is not a released or independently verified endpoint antivirus. The roadmap below distinguishes the mainline baseline from this in-flight prototype.

---

## 1. Vendor-by-vendor reference set

| Benchmark product | Capability areas documented by the vendor | What NeoX should learn from it |
|---|---|---|
| **Bitdefender Total Security / Antivirus Plus** | Multi-layer antivirus and behavioral threat defence; online threat and phishing prevention; unsafe-download protection; ransomware remediation; vulnerability checks; firewall; scam/email protection in applicable premium tiers; secure banking (Safepay); VPN, password manager, anti-tracker, webcam/microphone protection and parental controls in the broader suite. | Treat malware prevention, web reputation, ransomware recovery, network controls and privacy utilities as separate modules. A browser warning is not a substitute for endpoint scanning or file recovery. |
| **Malwarebytes Premium** | Real-time device protection against malware, phishing, exploits, ransomware, Trojans, botnets and spyware; Browser Guard for in-browser scam/web protection, ad blocking and tracker blocking; data-breach notifications; VPN and identity protection in higher bundles. | Strong browser/endpoint pairing is a useful model. Keep browser protection and the endpoint scanning engine independently testable, and make plan-dependent services optional integrations. |
| **Norton 360** | Multi-layer malware/ransomware protection; Smart Firewall; AI-assisted scam and deepfake protection; password manager; VPN; PC cloud backup; SafeCam; dark-web monitoring and parental controls in applicable plans. | Add recovery, not just detection: tested backup/restore is a distinct ransomware-resilience control. Scam protection should cover messages and social engineering as well as URLs. |
| **ESET HOME Security / Security Ultimate** | Detection engine and machine-learning protection; exploit and script-attack blocking; anti-phishing and web access protection; HIPS/Ransomware Shield; firewall, network inspector and network-attack protection; safe banking/browsing; browser privacy; parental controls, webcam protection, anti-theft and additional encryption/identity features depending on edition. ESET's newer plan pages also describe AI-chat safety and ransomware file recovery. | Build layered detections and explicit network/device posture rather than relying on one URL score. AI-content safety is becoming a broader product category, but NeoX's hidden-instruction / prompt-injection focus remains a distinct area to develop and measure. |
| **McAfee+ Premium / Total Protection** | Antivirus and web protection; Scam Detector for text, email and video scams; advanced firewall; identity monitoring; password manager; secure VPN; file shredder and tracker removal, with device-count and family-plan differences. | Treat scam/identity protection as first-class signals, but keep personal-identifier monitoring opt-in and minimise data shared with external services. |
| **Microsoft Defender Antivirus** | Windows-integrated real-time, behavior-based and heuristic protection; file and process monitoring; cloud-delivered protection; optional potentially unwanted application blocking; continuously updated protection. Related Windows Security controls include firewall, SmartScreen/network protection and Controlled Folder Access. | Prefer safe integration with the active Windows security provider before trying to write an antivirus engine from scratch. Detect provider status and expose the true Windows security posture without disabling another antivirus. |
| **F-Secure Total** | Antivirus and ransomware protection; Banking Protection and Browsing Protection; shopping/site trust and scam protection; VPN; identity protection; unsafe-Wi-Fi alerts; ad/cookie controls; multi-platform device coverage. | Browser trust should extend to shopping and banking workflows, not only phishing URLs. Network and identity extras should be transparent, opt-in and clearly scoped. |
| **Surfshark Antivirus / Surfshark One** | Real-time device scanning; quick/full/custom/scheduled scans; quarantine; external-storage scanning; web protection (Windows-specific); ransomware and webcam protection; bundle extras including VPN, scam protection, breach alerts and Alternative ID. | Offer the core security layer independently from bundle extras. External drives and quarantine are endpoint capabilities, not extension capabilities. |
| **TotalAV** | Real-time protection for files/downloads/executables; cloud scanning; scheduled scans; malware remediation and quarantine; phishing/scam web protection; ransomware and PUA protection; ad blocking, VPN, password manager, breach monitoring and tune-up tools depending on plan. | A useful UX reference for simple scan states and remediation. Avoid unverified cleaners, registry changes and performance claims; every scan result must identify the engine and scope. |
| **Kaspersky Premium** | Real-time multi-layer antivirus; safe browsing/anti-phishing and online payment protection; firewall/network attack blocking; anti-ransomware and cryptojacking protection; stalkerware detection; data-leak/identity protection; password manager and document vault; smart-home/Wi-Fi monitoring and parental controls in the wider ecosystem. | Cover identity, payment and home-network risks as distinct surfaces. Treat jurisdictional availability and regulatory constraints as a deployment decision that must be rechecked for the target market. |

### Primary vendor references

- [Bitdefender Total Security feature guide](https://www.bitdefender.com/consumer/support/answer/121668/)
- [Malwarebytes Premium plans and Browser Guard](https://www.malwarebytes.com/premium)
- [Norton 360 India plans](https://in.norton.com/products/norton-360) · [Norton 360 Deluxe](https://in.norton.com/products/norton-360-deluxe) · [Norton Cloud Backup](https://in.norton.com/feature/backup)
- [ESET India protection plans](https://www.eset.com/in/home/protection-plans/) · [ESET Windows feature comparison](https://support.eset.com/en/kb318-features-available-in-windows-eset-home-products)
- [McAfee India Total Protection](https://www.mcafee.com/en-in/antivirus/mcafee-total-protection.html)
- [Microsoft Defender Antivirus documentation](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows)
- [Microsoft Defender MpCmdRun command-line requirements and exit codes](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)
- [Chrome Native Messaging process and caller behavior](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
- [F-Secure Total](https://www.f-secure.com/en/total)
- [Surfshark Antivirus](https://surfshark.com/antivirus) · [Surfshark Antivirus features](https://surfshark.com/antivirus-features)
- [TotalAV antivirus protection](https://www.totalav.com/security/antivirus) · [TotalAV feature guide](https://help.totalav.com/en/account/-/acc-features-and-benefits)
- [Kaspersky Premium India](https://www.kaspersky.co.in/premium) · [Kaspersky Premium feature overview](https://www.kaspersky.co.in/lp/premium-clp)

---

## 2. Combined capability map

The ten-product benchmark converges on the following feature families. The first group is the security core; the second group is the broader consumer-suite layer.

| Capability family | Priority for NeoX | Browser extension alone? | Required direction |
|---|---:|---|---|
| Real-time malware / file scanning and remediation | P1 foundation; endpoint delivery in P2 | No | Signed Windows companion plus a trusted, maintained scanning engine; report scan scope and engine/version. |
| Phishing, malicious URLs, redirects and unsafe downloads | P1 | Partly | Browser reputation, canonical domain identity, redirect context, DNR enforcement for confirmed threats, and truthful download verdicts. |
| Scam and social-engineering detection | P1 | Partly | Correlate page, origin, form destination, message/link and risk context; expand to scam-pattern coverage without collecting secrets. |
| Exploit, behavior and script-based attack detection | P2 | No, not comprehensively | Use trusted endpoint engine and supported OS telemetry; do not claim exploit prevention from DOM heuristics. |
| Ransomware defence and recovery | P2 | No | Integrate Windows Controlled Folder Access / trusted engine, protected-folder posture, and verified backup/restore. |
| Firewall, network attack and Wi-Fi/router visibility | P2 | No | Read Windows Firewall posture; add user-approved rules and carefully scoped network/home-device diagnostics. |
| Vulnerability and software-security posture | P2 | Limited | Inventory OS/app update posture through supported Windows APIs; provide safe remediation links, not silent registry edits. |
| Browser privacy, tracking and malicious-ad filtering | P1 | Yes, within browser scope | Conservative DNR rules, per-site controls, explainable blocks and breakage testing. |
| Identity and data-breach monitoring | P3 | No | Opt-in integration with reputable providers; minimise identifiers and avoid building a sensitive identity database. |
| VPN / connection privacy | P3 | No, not as a real device-wide VPN | Integrate a reputable provider or build a separate audited native client; an extension proxy is not whole-device coverage. |
| Password manager | P3 | Not safely as ordinary extension storage | Prefer established vault integrations; do not store vault secrets in NeoX local extension storage. |
| Parental / family safety | P3 | Not device-wide | Integrate OS family controls or a dedicated service; make browser-only restrictions explicit. |
| Webcam / microphone privacy, anti-theft, external-drive scans | P2/P3 | No | Native OS integration with explicit permissions and reliable device/process attribution. |
| Device health, backup, multi-device management | P3 | No | Verified posture and recovery first; central account/device management only after account security is hardened. |
| AI-agent / prompt-injection defence | P1 — NeoX differentiator | Yes, for covered browser pages | Harden hidden-content analysis, visible-vs-hidden mismatch analysis and safe extraction; explicitly mark inaccessible frames and surfaces. |

---

## 3. Honest NeoX baseline versus the benchmark

The current `main` branch is a browser-security foundation. It is **not** equivalent to any of the ten endpoint antivirus products. Open draft [PR #2](https://github.com/bhavsarneel2008-bit/NeoX/pull/2) adds an early Windows FileGuard bridge prototype; it is not merged to `main`, is not release-ready, and does not yet produce an authoritative clean/malicious file verdict.

| Capability | NeoX status in the current PR branch | Gap |
|---|---|---|
| AI prompt-injection / hidden-instruction inspection | **Implemented heuristic foundation** | Expand evasion coverage, accessible-name/ARIA analysis, confidence/explanations, performance and holdout benchmarks. Not a guarantee against all prompt injection. |
| URL anomaly / lookalike indicators | **Partially implemented** | No live reputation service; unify PSL, IDN and brand-domain decisions across navigation, links and forms. |
| Scam and credential-form indicators | **Partially implemented** | Needs broader workflow/context analysis and false-positive/false-negative metrics. |
| Navigation / redirect risk context | **Wired on the roadmap PR branch; runtime verification pending** | Detection/warning only. Confirmed bad destinations still need a pre-navigation blocking mechanism and live Chrome validation. |
| User-managed domain blocking | **Implemented** | Preserve exact user control, error recovery and explainability. |
| Browser download alerts | **Implemented using Chrome danger states** | Not a NeoX content scan or a malware verdict. |
| FileGuard native bridge + Defender posture query | **Early prototype in open PR #2 only; not in main or a signed release** | Review extension-origin checks, native-message protocol, installation/update integrity, Windows permissions and runtime behavior. |
| On-demand Defender scan of completed Chrome downloads | **Early prototype in open PR #2 only; verdict remains unknown** | The host invokes Defender's custom-scan command. Exit code 0 is ambiguous between no malware and successful remediation; exit code 2 is also ambiguous. Needs authoritative Protection History reconciliation and Windows runtime testing. |
| Independent always-on endpoint antivirus engine | **Not implemented** | The prototype invokes Microsoft Defender on user request; NeoX has no independent real-time scanning engine. |
| Quarantine, restore and external-drive scanning | **Not implemented** | Requires authoritative scan results, safe isolation/recovery and additional endpoint workflows. |
| Ransomware protection / file recovery | **Not implemented** | Requires OS security integration and tested backup/restore. |
| Firewall / network / Wi-Fi protection | **Not implemented** | Requires OS-level integration. |
| Identity, VPN, password vault, parental controls | **Not implemented** | Prefer optional audited integrations over rushed in-house substitutes. |

### FileGuard prototype — review status, not a release claim

The open PR #2 branch (`security/baseline-hardening-2026-12-27`) contains:
- A C# Native Messaging host registered for one exact Chrome extension origin.
- A bounded, length-prefixed JSON protocol and strict request-shape/version checks.
- Read-only Defender posture retrieval through `Get-MpComputerStatus`.
- User-initiated invocation of the fixed Microsoft Defender `MpCmdRun.exe` custom-scan command for a completed Chrome download.
- Local fixed-drive/file-path checks and a console-based native-host test harness.

The prototype deliberately does **not** claim a clean or malicious result. It maps Defender exit code 0 to `completed_unverified` with `verdict: unknown`, because Defender documents that code as either no malware found or malware successfully remediated. It maps code 2 to `review_required` with `verdict: unknown`, because that code can indicate a remediation issue, a required user action or a scan error.

Microsoft's MpCmdRun guidance says the command-line tool must be run from an elevated command prompt. Chrome launches this Native Messaging host under the browser's user context. This prototype has no verified consent-based elevation broker or privileged Windows service, so scan invocation from a normal Chrome session is **not operationally verified**. Do not run Chrome as administrator as a workaround.

Before this can be called a dependable Windows integration:
- **CI run #157 passed all four jobs:** Node extension tests/package, .NET native-host protocol tests on Windows, .NET native-host protocol tests on Linux, and the self-contained Windows x64 companion package build/upload.
- The unsigned Windows artifact is `NeoX-FileGuard-Windows-x64-UNSIGNED` (32,949,367 bytes; SHA-256 `0b0b637a142f78bb881f3570fab81ad4c5c8267f534845acada0eb9c379873ab`). It is retained as a workflow artifact until 13 January 2027. This is protocol/build evidence, not an installed-host or Defender scan integration test.
- **Elevation blocker:** Microsoft's `MpCmdRun.exe` documentation requires an elevated command prompt. Chrome launches the Native Messaging host under the browser's user token by default. The current installer/host does not implement a separately approved elevation broker or privileged Windows service, so do not assume the scan command will work from an ordinary unelevated Chrome session. Design and test a least-privilege, user-consented privileged handoff before offering this as a working scan feature; never launch the entire browser as administrator as a workaround.
- Test installation, removal, native-host registration, Defender active/passive/disabled states, UAC/elevation handoff, scan timeouts, service-worker disconnects and Protection History reconciliation on supported Windows versions.
- Address the path validation-to-scan time-of-check/time-of-use window and verify executable/install/update integrity.
- Produce a signed, reproducible companion package. The branch's installer guide states that the distributed binary is not Authenticode-signed.
- Keep scan outcomes `unknown` until an authoritative result can be reconciled; never convert a successful process exit into a clean-file verdict.
- Do not imply this prototype provides continuous real-time endpoint protection, ransomware protection, quarantine or system-wide firewall coverage.

---

## 4. Prioritized implementation plan

### P0 — Make existing protections trustworthy

1. Finish security review of the extension, content scripts, message handlers, permissions, allowlists and update/build pipeline.
2. Verify the existing navigation integration in live Chrome, including service-worker suspension/restart, redirect flows, permission-denial behavior and clean-profile tests.
3. Unify canonical URL and registrable-domain handling; use the existing Public Suffix List and brand-risk helpers rather than duplicating logic.
4. Establish a replaceable threat-reputation provider interface with signed/versioned feeds, freshness and degraded-state behavior. Never treat unavailable or stale reputation as clean.
5. Create a versioned benign/malicious/suspicious/edge-case corpus and measure precision, recall, false positives, false negatives, latency and memory.

**Exit gate:** reproducible tests and runtime evidence exist for every protection claim; unsupported capabilities display as unavailable/not scanned.

### P1 — Finish a strong Browser Shield

1. Real-time URL/phishing and malicious-redirect protection, using DNR to block only confirmed threats and clear interstitials to explain the verdict.
2. ScamShield expansion for fake support, KYC/refund/delivery lures, suspicious payment flows, fake shops, remote-access lures and credential harvesting.
3. Download URL/hash reputation and accurate Chrome warning integration; do not label a file scanned until a real scanning engine has inspected its bytes.
4. AI Sentinel hardening for hidden instructions, invisible Unicode, CSS camouflage, off-screen content, deceptive accessibility metadata, nested frames and dynamic DOM changes.
5. Privacy filtering for trackers and known malicious ads, with conservative rules, per-site exceptions and compatibility testing.
6. Unified protection dashboard that distinguishes **blocked / warned / reputation checked / scanned / not scanned / unavailable / degraded**.

**Exit gate:** measurable holdout results, low and understood false-positive rate, runtime testing and clear limits.

### P2 — Build Windows Endpoint Shield

Deliver in this order:

1. **Compatibility and posture:** identify the active antivirus provider and read Windows Defender / Windows Security status. Never disable, compete with or silently alter the user's existing antivirus.
2. **Secure native bridge:** signed installer and updates, narrow Native Messaging surface, strict schema/size validation, authenticated local IPC, least privilege and auditable operations.
3. **Real file scanning:** begin with supported Microsoft Defender integration or another explicitly selected maintained engine. Support user-selected files and browser downloads; record engine, version, hash, scan time and verdict.
4. **Quarantine and restore:** isolate only on an authoritative verdict or explicit user approval; maintain an audit trail and safe restore flow.
5. **Ransomware resilience:** report and guide Windows Controlled Folder Access, protected folders and backup/restore. Do not promise prevention without end-to-end tests.
6. **Firewall and network:** expose Windows Firewall profiles and implement user-approved, reversible rules; add network/Wi-Fi diagnostics only with clear scope.
7. **Endpoint telemetry:** after core scanning is reliable, add carefully scoped behavior monitoring for suspicious scripts, process launches, persistence and network patterns. Avoid early kernel drivers and destructive auto-remediation.

**Exit gate:** signed and reproducible build, least-privilege review, clean install/uninstall, active-antivirus coexistence, scan/quarantine/restore evidence and independent security review.

### P3 — Broader suite integrations

- **Identity and breach alerts:** opt-in, provider-backed and data-minimised.
- **VPN:** audited provider integration or separately engineered native VPN; never market a browser proxy as device-wide.
- **Password vault:** integrate a proven vault; do not invent a plaintext or weakly protected credential store.
- **Parental/family controls:** supported OS/vendor integration with explicit guardian and device scope.
- **Webcam/microphone, anti-theft and home-network protection:** native permissions, transparent user controls and tested rollback.
- **Backup, recovery and multi-device dashboard:** only after device identity, account recovery and data protection are hardened.

---

## 5. Product principles to preserve

1. **One NeoX product, two protection layers:** Browser Shield and Endpoint Shield share policy and status, but their coverage remains separately visible.
2. **AI Sentinel remains a first-class differentiator:** do not dilute the original prompt-injection work into generic antivirus marketing.
3. **Local-first by default:** do not upload full URLs, page text, files, credentials, cookies or browsing history by default.
4. **No pretend scanning:** a download alert or URL lookup is not a file scan.
5. **No dangerous automation:** no silent file deletion, process termination, firewall change, Defender disablement or irreversible quarantine based only on a heuristic.
6. **No false safe state:** stale feeds, unsupported surfaces, missing permissions, failed scans and unavailable services must appear degraded or unknown.
7. **Integrate before reinventing:** use maintained endpoint engines and established identity/VPN/password services unless NeoX has the engineering, update and independent-testing capacity to own them.
8. **Measure before marketing:** compare NeoX to the benchmark using a documented corpus and independent lab results; do not copy competitors' AV-TEST scores or imply equivalent detection.
9. **Region and plan awareness:** do not hard-code commercial features, VPN availability or regulatory assumptions from another country or subscription tier.

## 6. Official technical references for implementation

- [Chrome Declarative Net Request](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest)
- [Chrome Downloads API](https://developer.chrome.com/docs/extensions/reference/api/downloads)
- [Chrome Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
- [Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-antivirus/)
- [Microsoft Controlled Folder Access](https://learn.microsoft.com/en-us/defender-endpoint/controlled-folder-access)
- [Windows Firewall](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/)
