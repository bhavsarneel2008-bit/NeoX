using System.Text;
namespace NeoX.NativeHost;
public interface IPowerShellExecutableLocator { string? FindPowerShell(); }
public sealed class PowerShellExecutableLocator : IPowerShellExecutableLocator
{
    public string? FindPowerShell()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var path = Path.Combine(systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        return File.Exists(path) ? path : null;
    }
}
public static class DefenderWmiScanCommand
{
    public static IReadOnlyList<string> BuildArguments(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || filePath.Length > 4096)
            throw new ArgumentException("A bounded file path is required.", nameof(filePath));
        var encodedPath = Convert.ToBase64String(Encoding.UTF8.GetBytes(filePath));
        var script =
            "$ErrorActionPreference = 'Stop'\n" +
            "$ProgressPreference = 'SilentlyContinue'\n" +
            "$scanPath = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encodedPath + "'))\n" +
            "try {\n" +
            "  if (-not (Test-Path -LiteralPath $scanPath -PathType Leaf)) { [Console]::Out.WriteLine('NEOX_FILE_MISSING'); exit 4 }\n" +
            "  $methodResult = Invoke-CimMethod -ClassName 'MSFT_MpScan' -Namespace 'root/Microsoft/Windows/Defender' -MethodName 'Start' -Arguments @{ ScanType = [byte]3; ScanPath = $scanPath } -ErrorAction Stop\n" +
            "  if ($null -eq $methodResult -or $null -eq $methodResult.ReturnValue) { [Console]::Out.WriteLine('NEOX_PROVIDER_UNAVAILABLE'); exit 6 }\n" +
            "  [Console]::Out.WriteLine('NEOX_WMI_RETURN=' + [string]$methodResult.ReturnValue)\n" +
            "  exit 0\n" +
            "} catch {\n" +
            "  $exception = $_.Exception\n" +
            "  while ($null -ne $exception.InnerException) { $exception = $exception.InnerException }\n" +
            "  if ($exception -is [System.UnauthorizedAccessException] -or $exception.HResult -eq -2147024891 -or $exception.HResult -eq -2147217405) { [Console]::Out.WriteLine('NEOX_ACCESS_DENIED'); exit 5 }\n" +
            "  [Console]::Out.WriteLine('NEOX_PROVIDER_UNAVAILABLE'); exit 6\n" +
            "}";
        return ["-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",
            Convert.ToBase64String(Encoding.Unicode.GetBytes(script))];
    }
}