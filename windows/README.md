# NeoX Sentinel — Windows companion (development build)

NeoX Sentinel is a separate Windows native-messaging host for the NeoX Chrome extension. This initial companion exposes two fixed operations:

- Read-only Windows Defender and Windows Firewall posture reporting.
- A user-requested Microsoft Defender custom scan for a completed Chrome download located inside the current user's Downloads folder.

It does not run as a Windows service, install a driver, change firewall rules, disable another antivirus product, quarantine files, or claim that a submitted file is clean.

## Requirements

- Windows 10/11.
- .NET 8 SDK for building the companion.
- Windows PowerShell 5.1.
- Microsoft Defender cmdlets available for the status and scan operations.
- NeoX extension loaded in Chrome.

## Install

1. Load the NeoX extension from the repository root in Chrome.
2. Open chrome://extensions and copy the NeoX extension ID.
3. Open PowerShell in the repository's windows folder.
4. Run:

   .\Install-NeoXSentinel.ps1 -ExtensionId YOUR_32_CHARACTER_EXTENSION_ID

5. Restart Chrome completely.
6. Open the NeoX dashboard and select **Check Windows security**.

The installer publishes a self-contained x64 host under the current user's LocalAppData Programs directory and registers it under the current user's Chrome Native Messaging registry key. It does not require machine-wide registry modification.

## Download scan workflow

In NeoX's dashboard, choose **Request Defender scan** for a completed download. The extension retrieves the download's local path and passes it to the native host. The host independently verifies that the path exists beneath the current user's Downloads directory, rejects directories and reparse points, and invokes the fixed Microsoft Defender custom-scan cmdlet.

The response means only that Windows Defender accepted the request. It is not a scan-completion event or a clean-result verdict. Use Windows Security to review the actual scan and any detections.

## Security boundaries

- The native host accepts only get_device_health and request_defender_scan.
- It does not accept shell commands, PowerShell text, executable paths, or arbitrary process arguments from the extension.
- The scan path is passed through an environment variable, not interpolated into the PowerShell script.
- File scans are limited to the current user's Downloads directory.
- Native messages are length-limited and JSON-depth-limited.
- The extension ID is bound in the host manifest's allowed_origins list.
- No cloud upload occurs.
- The host runs with the current user's privileges; it does not elevate itself.

## Uninstall

Run:

   .\Uninstall-NeoXSentinel.ps1

This removes the current-user native messaging registration and the installed companion files.

## Development status

This is an unsigned development build. It has not yet undergone Windows runtime testing, installer signing, SmartScreen reputation review, or independent security assessment. PowerShell/Defender cmdlet availability varies by Windows edition and security configuration.
