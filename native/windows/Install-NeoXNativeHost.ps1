[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-p]{32}$')]
    [string]$ExtensionId
)

$ErrorActionPreference = 'Stop'
$hostName = 'com.neox.fileguard'
$sourceExe = Join-Path $PSScriptRoot 'NeoX.NativeHost.exe'
$installDirectory = Join-Path $env:LOCALAPPDATA 'Programs\NeoX\FileGuard'
$installedExe = Join-Path $installDirectory 'NeoX.NativeHost.exe'
$manifestPath = Join-Path $installDirectory 'com.neox.fileguard.json'
$settingsPath = Join-Path $installDirectory 'native-host-settings.json'
$settingsTempPath = $settingsPath + '.tmp'
$registryPath = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\' + $hostName

if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf)) {
    throw 'NeoX.NativeHost.exe is missing. Extract the complete FileGuard companion package first.'
}

New-Item -ItemType Directory -Path $installDirectory -Force | Out-Null
Copy-Item -LiteralPath $sourceExe -Destination $installedExe -Force

$manifest = @{
    name = $hostName
    description = 'NeoX FileGuard local Microsoft Defender bridge'
    path = $installedExe
    type = 'stdio'
    allowed_origins = @('chrome-extension://' + $ExtensionId + '/')
}
$json = $manifest | ConvertTo-Json -Depth 4
$utf8WithoutBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestPath, $json, $utf8WithoutBom)

# Program.cs independently checks Chrome's --parent-window origin against
# this per-install setting before processing any native-messaging command.
$hostSettings = [ordered]@{
    AllowedExtensionId = $ExtensionId
}
$hostSettingsJson = $hostSettings | ConvertTo-Json -Depth 2
[System.IO.File]::WriteAllText($settingsTempPath, $hostSettingsJson, $utf8WithoutBom)
Move-Item -LiteralPath $settingsTempPath -Destination $settingsPath -Force

New-Item -Path $registryPath -Force | Out-Null
Set-Item -Path $registryPath -Value $manifestPath

Write-Host 'NeoX FileGuard native host registered for this Windows user.'
Write-Host ('Chrome extension ID: ' + $ExtensionId)
Write-Host ('Native host: ' + $installedExe)
Write-Host 'Restart Chrome and open the NeoX popup to check the Windows Defender connection.'
