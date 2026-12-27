$ErrorActionPreference = 'Stop'
$hostName = 'com.neox.fileguard'
$registryPath = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\' + $hostName
$installDirectory = Join-Path $env:LOCALAPPDATA 'Programs\NeoX\FileGuard'

if (Test-Path -LiteralPath $registryPath) {
    $registeredManifest = (Get-Item -LiteralPath $registryPath).GetValue('')
    $expectedManifest = Join-Path $installDirectory 'com.neox.fileguard.json'
    if ($registeredManifest -and [System.IO.Path]::GetFullPath($registeredManifest) -eq [System.IO.Path]::GetFullPath($expectedManifest)) {
        Remove-Item -LiteralPath $registryPath -Recurse -Force
    } else {
        throw 'The Chrome registry entry points to a different native host. It was not removed.'
    }
}

if (Test-Path -LiteralPath $installDirectory) {
    Remove-Item -LiteralPath $installDirectory -Recurse -Force
}

Write-Host 'NeoX FileGuard native host registration removed.'
