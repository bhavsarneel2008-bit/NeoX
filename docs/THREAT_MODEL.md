# NeoX 2.0 Threat Model

## Product boundary

NeoX is one Chrome Manifest V3 extension. The existing AI Sentinel prompt-injection scanner remains the core. URL indicators, initial ScamShield signals, user-managed domain blocking, Chrome download danger alerts and preferences operate within the same extension.

This is not a full antivirus or endpoint protection product.

## Assets

- User browsing context and website origins.
- Original AI Sentinel findings and trusted-origin preferences.
- User-managed domain blocklist and DNR rule state.
- Local security settings and event history.
- Popup/options extension message handlers.
- Browser download metadata.
- The current committed main-frame URL, read transiently for local scoring only.

## Trust boundaries

- Webpage DOM and visible text are untrusted.
- Content scripts are less trusted than the extension service worker.
- Privileged service-worker messages are accepted only from the exact NeoX popup and options page URLs; arbitrary extension-origin pages, paths, query strings and fragments are rejected.
- The manual page-scan bridge returns capped finding metadata, not full matched page text.
- Chrome download danger states are browser-provided signals, not independent NeoX file verdicts.
- Local URL and ScamShield analyses are heuristic and advisory.

## Threats and mitigations

| Threat | Current mitigation | Remaining work |
|---|---|---|
| Malformed URL input | URL parser and input length bound | Fuzz testing |
| Brand-like deceptive hostname | Small local label checks | Public Suffix List and maintained brand data |
| Unauthorized domain-block requests | Exact popup/options sender-path allowlist and domain normalization | Browser integration tests |
| Blocklist storage/DNR divergence | Serialized mutations, reconciliation and rollback attempts | Failure injection against real Chrome APIs |
| Sensitive URL collection | Active-tab URL inspected on popup open; events store origin only | Independent content-script storage audit |
| Page-text exposure through popup | Bridge returns capped metadata, not matched text | Review all legacy scanner paths |
| Download falsely represented as malware | Chrome classifications remain distinct; scan failures are review states | Independent file scanning remains absent |
| User preference bypass | Settings validated in service worker; manual page scan preference checked by content script | Browser runtime tests |
| Service-worker interruption | Chrome local storage and DNR persistence; reconciliation | Restart/suspension tests |
| Navigation history exposure | Full URL used transiently by local analyzer; event stores only destination hostname, score and bounded signals | Independent privacy audit and Chrome runtime verification |

## Safety properties

- Heuristic URL scores never automatically block a website.
- A user explicitly requests every domain block.
- Download warnings never trigger automatic acceptance.
- NeoX does not collect passwords, cookies or session tokens.
- A low URL score is never described as proof of safety.
- A Chrome danger state is never described as an independent NeoX file scan.
- New manual-scan bridge does not return full page-text evidence to the popup.

## Known gaps

No live threat-intelligence provider, independently validated scam classifier, independent file-content scanner, Windows native host, system-wide network enforcement, VPN or independently verified ransomware protection is included. The original content script and its existing UI need a separate security audit before public distribution.
