# NeoX 2.0 Foundation Threat Model

## Assets

- User browsing context and page origins.
- User-managed blocklist.
- Local security event history.
- Extension message handlers.
- Browser download metadata.
- AI Sentinel finding summaries returned to the popup.

## Trust boundaries

- Webpage content is untrusted.
- Content scripts are less trusted than the extension service worker.
- Popup messages are accepted only from NeoX extension pages.
- The AI Sentinel content-script bridge accepts only the fixed scan request and returns capped metadata.
- Browser-provided download danger states are treated as browser signals, not independent NeoX verdicts.
- Local URL analysis is advisory and does not establish reputation.

## Threats and mitigations

| Threat | Current mitigation | Remaining work |
|---|---|---|
| Malformed URL input | URL parser and input-length limit | Fuzz tests |
| Misleading domain labels | Conservative local brand-label checks | Public Suffix List and maintained brand data |
| Unauthorized dynamic block rules | Extension-page sender validation and domain validation | Automated messaging tests |
| DNR rule ID collision | Existing rule inspection and collision probing | Recovery/reconciliation testing |
| Sensitive URL collection | URL analysis is transient; events store origin only | Audit existing content script storage |
| Page-text exposure through popup | AI Sentinel bridge returns finding metadata without matched text | Review legacy scanner, test every message path |
| Download falsely shown clean | Only Chrome danger states are recorded; UI disclaims file scanning | Native companion and file scanning |
| Service-worker interruption | Persistent Chrome storage and DNR rules | Failure injection tests |

## Safety properties

- No automatic blocking based solely on heuristic URL risk.
- User confirmation is required to add a local domain block.
- No automatic acceptance of dangerous downloads.
- No shell execution or privileged Windows operation.
- No credential collection.
- No claim that a URL is safe based on a low heuristic score.
- No full page-text payload is added to the popup scan response.

## Known gaps

The foundation does not yet include a remote threat-intelligence provider, malware file scanner, native host, system-wide network enforcement, signed threat feed, or independent security evaluation.
