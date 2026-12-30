namespace NeoX.NativeHost;
public interface IDefenderScanner
{
    Task<NativeHostResponse> ScanDownloadAsync(int downloadId, string filePath, Action<int>? progress = null);
}
public sealed class DefenderScanner(ICommandRunner commandRunner, IPowerShellExecutableLocator powerShellLocator) : IDefenderScanner
{
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(60);
    public async Task<NativeHostResponse> ScanDownloadAsync(int downloadId, string filePath, Action<int>? progress = null)
    {
        if (!OperatingSystem.IsWindows()) return Failure("unsupported_os", "FileGuard scan requests are available only on Windows.", downloadId);
        if (downloadId <= 0) return Failure("invalid_request", "The Chrome download identifier is invalid.", downloadId);
        var validation = LocalFileValidator.Validate(filePath);
        if (!validation.Ok || validation.File is null) return Failure("invalid_file", validation.Message, downloadId);
        var powershell = powerShellLocator.FindPowerShell();
        if (string.IsNullOrWhiteSpace(powershell)) return Failure("powershell_unavailable", "Windows PowerShell could not be located.", downloadId, validation.File);
        try
        {
            var result = await commandRunner.RunAsync(powershell, DefenderWmiScanCommand.BuildArguments(validation.File.FullName),
                RequestTimeout, progress).ConfigureAwait(false);
            if (result.TimedOut) return Failure("timed_out", "The Defender WMI scan request did not return within 60 seconds. Check Windows Security protection history before retrying.", downloadId, validation.File);
            var output = result.StandardOutput ?? string.Empty;
            if (result.ExitCode == 5 || output.Contains("NEOX_ACCESS_DENIED", StringComparison.Ordinal))
                return Failure("access_denied", "Windows denied the Defender WMI scan request in the current user context. Administrator authorization or device policy may be required. NeoX did not elevate or retry with higher privileges.", downloadId, validation.File);
            if (result.ExitCode == 4 || output.Contains("NEOX_FILE_MISSING", StringComparison.Ordinal))
                return Failure("invalid_file", "The selected download no longer exists.", downloadId, validation.File);
            if (result.ExitCode != 0)
                return Failure("provider_unavailable", "The Microsoft Defender WMI scan provider could not accept the request. No scan verdict is available.", downloadId, validation.File);
            var marker = output.Split(['\r','\n'], StringSplitOptions.RemoveEmptyEntries)
                .LastOrDefault(line => line.StartsWith("NEOX_WMI_RETURN=", StringComparison.Ordinal));
            if (marker is null || !uint.TryParse(marker["NEOX_WMI_RETURN=".Length..], out var providerReturnCode))
                return Failure("provider_unavailable", "The Defender WMI provider did not return a recognizable response. No scan verdict is available.", downloadId, validation.File);
            if (providerReturnCode != 0)
                return Failure("provider_rejected", "The Defender WMI provider returned a non-zero status (" +
                    providerReturnCode.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                    "). No scan-completion or file-safety verdict is available.", downloadId, validation.File,
                    checked((int)Math.Min(providerReturnCode, (uint)int.MaxValue)),);
            return new NativeHostResponse
            {
                Ok = true, Status = "scan_request_returned_unverified",
                Message = "The Microsoft Defender WMI scan method accepted the request and returned control. This does not prove that scanning completed or establish a clean/malicious verdict. Check Windows Security > Protection history.",
                Verdict = "unknown", DefenderProviderReturnCode = 0, DownloadId = downloadId,
                FileName = validation.File.Name, FileSize = validation.File.Length
            };
        }
        catch
        {
            return Failure("provider_unavailable", "The Microsoft Defender WMI scan request could not be started.", downloadId, validation.File);
        }
    }
    private static NativeHostResponse Failure(string status, string message, int? downloadId = null, FileInfo? file = null, int? providerReturnCode = null) =>
        new() { Ok = false, Status = status, Message = message, Verdict = "unknown",
            DefenderProviderReturnCode = providerReturnCode, DownloadId = downloadId, FileName = file?.Name, FileSize = file?.Length };
}