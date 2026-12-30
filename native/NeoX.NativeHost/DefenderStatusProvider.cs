using System.Text.Json;

namespace NeoX.NativeHost;

public interface IDefenderStatusProvider
{
    Task<NativeHostResponse> GetStatusAsync();
}

public sealed class DefenderStatusProvider(ICommandRunner commandRunner) : IDefenderStatusProvider
{
    private const string StatusScript =
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " +
        "try { $s=Get-MpComputerStatus; " +
        "[ordered]@{ antivirusEnabled=[bool]$s.AntivirusEnabled; " +
        "realTimeProtectionEnabled=[bool]$s.RealTimeProtectionEnabled; " +
        "signatureVersion=[string]$s.AntivirusSignatureVersion; " +
        "signatureUpdated=if($s.AntivirusSignatureLastUpdated){$s.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o')}else{$null}; " +
        "engineVersion=[string]$s.AMEngineVersion } | ConvertTo-Json -Compress -Depth 3 " +
        "} catch { [Console]::Error.WriteLine('DEFENDER_STATUS_UNAVAILABLE'); exit 3 }";

    public async Task<NativeHostResponse> GetStatusAsync()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new NativeHostResponse
            {
                Ok = false,
                Status = "unsupported_os",
                Message = "The NeoX Windows companion is available only on Windows."
            };
        }

        var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var powershell = Path.Combine(systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(powershell))
        {
            return Unavailable("Windows PowerShell could not be located.");
        }

        try
        {
            var result = await commandRunner.RunAsync(
                powershell,
                ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", StatusScript],
                TimeSpan.FromSeconds(20)).ConfigureAwait(false);

            if (result.TimedOut || result.ExitCode != 0 || string.IsNullOrWhiteSpace(result.StandardOutput))
                return Unavailable("Microsoft Defender status could not be queried on this device.");

            using var document = JsonDocument.Parse(result.StandardOutput);
            var root = document.RootElement;
            return new NativeHostResponse
            {
                Ok = true,
                Status = "available",
                Message = "Microsoft Defender status was read. This status is not a file-scan result.",
                AntivirusEnabled = ReadBoolean(root, "antivirusEnabled"),
                RealTimeProtectionEnabled = ReadBoolean(root, "realTimeProtectionEnabled"),
                SignatureVersion = ReadString(root, "signatureVersion"),
                SignatureUpdated = ReadString(root, "signatureUpdated")
            };
        }
        catch
        {
            return Unavailable("Microsoft Defender status could not be queried on this device.");
        }
    }

    private static bool? ReadBoolean(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) &&
        (value.ValueKind == JsonValueKind.True || value.ValueKind == JsonValueKind.False)
            ? value.GetBoolean()
            : null;

    private static string? ReadString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static NativeHostResponse Unavailable(string message) =>
        new()
        {
            Ok = false,
            Status = "unavailable",
            Message = message
        };
}
