namespace NeoX.NativeHost;

public interface IDefenderScanner
{
    Task<NativeHostResponse> ScanDownloadAsync(
        int downloadId,
        string filePath,
        Action<int>? progress = null);
}

public sealed class DefenderScanner(
    ICommandRunner commandRunner,
    IDefenderExecutableLocator executableLocator) : IDefenderScanner
{
    private static readonly TimeSpan ScanTimeout = TimeSpan.FromMinutes(30);

    public async Task<NativeHostResponse> ScanDownloadAsync(
        int downloadId,
        string filePath,
        Action<int>? progress = null)
    {
        if (!OperatingSystem.IsWindows())
            return Failure("unsupported_os", "FileGuard scanning is available only on Windows.", downloadId);

        if (downloadId <= 0)
            return Failure("invalid_request", "The Chrome download identifier is invalid.", downloadId);

        var validation = LocalFileValidator.Validate(filePath);
        if (!validation.Ok || validation.File is null)
            return Failure("invalid_file", validation.Message, downloadId);

        var executable = executableLocator.FindMpCmdRun();
        if (string.IsNullOrWhiteSpace(executable))
            return Failure("defender_unavailable", "Microsoft Defender's MpCmdRun utility could not be located.", downloadId);

        try
        {
            // Resolve a fixed Defender executable and pass the validated path as
            // a single argument. No shell or command-string interpolation is used.
            var result = await commandRunner.RunAsync(
                executable,
                ["-Scan", "-ScanType", "3", "-File", validation.File.FullName],
                ScanTimeout,
                progress).ConfigureAwait(false);

            if (result.TimedOut)
            {
                return new NativeHostResponse
                {
                    Ok = false,
                    Status = "timed_out",
                    Message = "The Defender scan exceeded NeoX's 30-minute wait limit. Check Windows Security protection history before taking action.",
                    DownloadId = downloadId,
                    FileName = validation.File.Name,
                    FileSize = validation.File.Length
                };
            }

            return result.ExitCode switch
            {
                0 => new NativeHostResponse
                {
                    Ok = true,
                    Status = "completed_unverified",
                    Message = "Microsoft Defender completed the scan command. Its documented exit code 0 can mean either no malware was found or malware was successfully remediated. NeoX cannot distinguish those outcomes from this code; check Windows Security protection history.",
                    DefenderExitCode = 0,
                    Verdict = "unknown",
                    DownloadId = downloadId,
                    FileName = validation.File.Name,
                    FileSize = validation.File.Length
                },
                2 => new NativeHostResponse
                {
                    Ok = true,
                    Status = "review_required",
                    Message = "Microsoft Defender returned exit code 2. Microsoft documents this as malware not remediated, user action required, or a scan error. This is not a confirmed malware verdict; check Windows Security protection history.",
                    DefenderExitCode = 2,
                    Verdict = "unknown",
                    DownloadId = downloadId,
                    FileName = validation.File.Name,
                    FileSize = validation.File.Length
                },
                _ => new NativeHostResponse
                {
                    Ok = false,
                    Status = "failed",
                    Message = "Microsoft Defender did not report a completed scan. No clean-file verdict is available.",
                    DefenderExitCode = result.ExitCode,
                    Verdict = "unknown",
                    DownloadId = downloadId,
                    FileName = validation.File.Name,
                    FileSize = validation.File.Length
                }
            };
        }
        catch
        {
            // Never reflect filesystem paths or process details back to Chrome.
            return Failure("failed", "The Microsoft Defender scan could not be started or completed.", downloadId);
        }
    }

    private static NativeHostResponse Failure(string status, string message, int? downloadId = null) =>
        new()
        {
            Ok = false,
            Status = status,
            Message = message,
            DownloadId = downloadId
        };
}
