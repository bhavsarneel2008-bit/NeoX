namespace NeoX.NativeHost;

public sealed record NativeHostResponse
{
    public string Type { get; init; } = "response";
    public string? RequestId { get; init; }
    public bool Ok { get; init; }
    public string Status { get; init; } = "failed";
    public string Message { get; init; } = "The operation could not be completed.";
    public string Engine { get; init; } = "Microsoft Defender Antivirus";
    public bool? AntivirusEnabled { get; init; }
    public bool? RealTimeProtectionEnabled { get; init; }
    public string? SignatureVersion { get; init; }
    public string? SignatureUpdated { get; init; }
    public int? DefenderExitCode { get; init; }
    public int? DefenderProviderReturnCode { get; init; }
    public string Verdict { get; init; } = "unknown";
    public string? FileName { get; init; }
    public long? FileSize { get; init; }
    public int? DownloadId { get; init; }
}

public sealed record NativeHostProgress
{
    public string Type { get; init; } = "progress";
    public string? RequestId { get; init; }
    public string Status { get; init; } = "scanning";
    public int ElapsedSeconds { get; init; }
    public string Message { get; init; } = "Microsoft Defender is scanning the selected download.";
}

public sealed record CommandResult(int ExitCode, string StandardOutput, bool TimedOut);

public sealed record NativeHostSettings
{
    public string AllowedExtensionId { get; init; } = string.Empty;
}
