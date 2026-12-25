$ErrorActionPreference = "Stop"
$registryPath = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.neox.sentinel"
$installRoot = Join-Path $env:LOCALAPPDATA "Programs\NeoXSentinel"

if (Test-Path -LiteralPath $registryPath) {
  Remove-Item -LiteralPath $registryPath -Force
}
if (Test-Path -LiteralPath $installRoot) {
  Remove-Item -LiteralPath $installRoot -Recurse -Force
}
Write-Host "NeoX Sentinel native messaging registration and files removed."
