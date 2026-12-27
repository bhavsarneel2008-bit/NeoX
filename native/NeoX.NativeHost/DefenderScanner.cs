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

        var validation = ValidateFile(filePath);
        if (!validation.Ok || validation.File is null)
            return Failure("invalid_file", validation.Message, downloadId);

        var executable = executableLocator.FindMpCmdRun();
        if (string.IsNullOrWhiteSpace(executable))
            return Failure("defender_unavailable", "Microsoft Defender's MpCmdRun utility could not be located.", downloadId);

        try
        {
            // The executable is resolved from the Windows Defender installation.
            // The untrusted file path is one ArgumentList item; no shell is involved.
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
        catch (Exception)
        {
            // Never reflect filesystem paths or process details back to the extension.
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

    private static (bool Ok, FileInfo? File, string Message) ValidateFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 4096)
            return (false, null, "The selected download path is missing or too long.");

        try
        {
            if (!Path.IsPathFullyQualified(path) ||
                path.StartsWith(@"\", StringComparison.Ordinal) ||
                path.StartsWith(@"\?", StringComparison.Ordinal) ||
                path.StartsWith(@"\.", StringComparison.Ordinal))
                return (false, null, "Only ordinary local absolute file paths can be scanned.");

            var fullPath = Path.GetFullPath(path);
            var root = Path.GetPathRoot(fullPath);
            if (string.IsNullOrEmpty(root) || root.Length < 3 ||
                root[1] != ':' || root[2] != Path.DirectorySeparatorChar)
                return (false, null, "The selected download must be on a local Windows drive.");

            if (fullPath[root.Length..].Contains(':', StringComparison.Ordinal))
                return (false, null, "Alternate data stream paths are not supported.");

            var file = new FileInfo(fullPath);
            if (!file.Exists)
                return (false, null, "The selected download no longer exists.");

            var attributes = File.GetAttributes(fullPath);
            if ((attributes & FileAttributes.Directory) != 0)
                return (false, null, "FileGuard accepts individual files, not directories.");
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                return (false, null, "FileGuard does not scan reparse-point files.");

            return (true, file, "File path accepted.");
        }
        catch (Exception)
        {
            return (false, null, "The selected download path could not be validated.");
        }
    }
}
