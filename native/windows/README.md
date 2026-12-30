# NeoX FileGuard — Windows companion

This optional companion connects the existing NeoX Chrome extension to the Microsoft Defender Antivirus installation on Windows. It is not a separate antivirus product and does not replace Defender.

## Install

1. Load the NeoX extension in Chrome (or install its signed store version when available).
2. Open `chrome://extensions`, enable Developer mode if using an unpacked build, and copy the NeoX extension ID.
3. Extract the FileGuard companion ZIP to a local folder.
4. Open Windows PowerShell 5.1 in that folder and run:

   ```powershell
   .\Install-NeoXNativeHost.ps1 -ExtensionId YOUR_32_CHARACTER_EXTENSION_ID
   ```

   The installer registers the host under the current Windows user (HKCU); it does not require administrator rights and does not change Defender settings or exclusions.
5. Restart Chrome. Open NeoX and check the FileGuard status.

The extension ID must match the installed NeoX build exactly. Re-run the installer if the extension ID changes.

## Scan a download

Open the NeoX popup, choose a completed download in FileGuard, and explicitly select **Scan with Microsoft Defender**. The extension sends only the selected Chrome download ID to its service worker. The service worker resolves the local path from Chrome's Downloads API and passes that path to the native host. The native host accepts only a local absolute file path and invokes the fixed Microsoft Defender `MpCmdRun.exe` executable using a process argument list; it never constructs a shell command.

NeoX records only the file name, size, Defender status and exit code. It does not store the local file path or file contents.

## Important result semantics

- Defender exit code `0` is ambiguous: Microsoft documents it as either no malware found **or** malware found and successfully remediated. NeoX reports `completed_unverified` with `verdict: unknown`; check Windows Security > Protection history.
- Defender exit code `2` can mean malware was not remediated, user action is required, **or** a scan error occurred. NeoX reports `review_required`, not a confirmed malware verdict.
- A missing host, unavailable Defender command, unsupported path, permission failure or timeout is never reported as a clean result.
- The scan is a user-initiated Microsoft Defender custom scan. It does not provide independent NeoX malware signatures or a second antivirus engine.

The native host uses Chrome Native Messaging's length-prefixed JSON protocol. The host registration includes only the exact NeoX extension ID; wildcard origins are not used.

## Limitations and release status

The companion remains an experimental integration, not a released endpoint antivirus.

- The workflow publishes an unsigned, self-contained Windows x64 package with the native host and installer scripts. It is for controlled testing only; it is not Authenticode-signed.
- The native host invokes Microsoft Defender `MpCmdRun.exe` for a custom scan. Microsoft requires MpCmdRun to run from an elevated Command Prompt. A Chrome-launched Native Messaging host runs under Chrome's user context, and this prototype has no approved elevation broker/service. Therefore scan invocation from an ordinary Chrome session is **not yet operationally verified**. Do not run Chrome as administrator as a workaround.
- Even where the command runs, exit code 0 is ambiguous (no malware found or successful remediation) and exit code 2 is ambiguous (remediation issue, user action or scan error). NeoX intentionally keeps the verdict unknown and does not quarantine.
- Browser/Windows runtime verification is still required on supported Windows versions, including Defender active/passive mode, UAC/elevation denial, large files, service-worker disconnect/restart, scan timeout and Protection History reconciliation.
- Address file replacement/TOCTOU, installer/native-host registration integrity, Authenticode signing, trusted updates and rollback before wider distribution.

Do not install unsigned binaries from untrusted sources and do not rely on FileGuard as your sole antivirus protection.

To remove the host, run:

```powershell
.\Uninstall-NeoXNativeHost.ps1
```
