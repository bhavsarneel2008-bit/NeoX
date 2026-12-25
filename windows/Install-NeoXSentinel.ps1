param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-p]{32}$')]
  [string]$ExtensionId
)

$ErrorActionPreference = "Stop"
$projectPath = Join-Path $PSScriptRoot "NeoX.Sentinel\NeoX.Sentinel.csproj"
$installRoot = Join-Path $env:LOCALAPPDATA "Programs\NeoXSentinel"
$hostName = "com.neox.sentinel"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
  throw ".NET SDK is required. Install the .NET 8 SDK and run this installer again."
}
if (-not (Test-Path -LiteralPath $projectPath)) {
  throw "NeoX Sentinel project file was not found: $projectPath"
}

New-Item -ItemType Directory -Path $installRoot -Force | Out-Null
dotnet publish $projectPath -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $installRoot
if ($LASTEXITCODE -ne 0) {
  throw "NeoX Sentinel publish failed with exit code $LASTEXITCODE."
}

$hostExecutable = Join-Path $installRoot "NeoX.Sentinel.exe"
if (-not (Test-Path -LiteralPath $hostExecutable)) {
  throw "Published NeoX Sentinel executable was not found."
}

$manifest = @{
  name = $hostName
  description = "NeoX Sentinel Windows security companion"
  path = $hostExecutable
  type = "stdio"
  allowed_origins = @("chrome-extension://$ExtensionId/")
}
$manifestPath = Join-Path $installRoot "com.neox.sentinel.json"
$json = $manifest | ConvertTo-Json -Depth 5
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestPath, $json, $utf8NoBom)

$registryPath = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$hostName"
New-Item -Path $registryPath -Force | Out-Null
Set-Item -Path $registryPath -Value $manifestPath

Write-Host ""
Write-Host "NeoX Sentinel native messaging host installed for Chrome."
Write-Host "Extension ID: $ExtensionId"
Write-Host "Host executable: $hostExecutable"
Write-Host "Restart Chrome completely before testing the integration."
Write-Host "This development build is not code-signed."
