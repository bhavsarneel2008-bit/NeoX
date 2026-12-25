using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using System.Text.Json;

internal static class Program
{
    private const int MaximumMessageBytes = 262144;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private static async Task<int> Main()
    {
        using Stream input = Console.OpenStandardInput();
        using Stream output = Console.OpenStandardOutput();

        try
        {
            while (true)
            {
                byte[] header = new byte[4];
                int first = input.ReadByte();
                if (first < 0) break;
                header[0] = (byte)first;
                input.ReadExactly(header, 1, 3);

                int length = BinaryPrimitives.ReadInt32LittleEndian(header);
                if (length <= 0 || length > MaximumMessageBytes)
                    throw new InvalidDataException("Invalid native message length.");

                byte[] payload = new byte[length];
                input.ReadExactly(payload);

                string requestId = "";
                object response;
                try
                {
                    using JsonDocument document = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 8 });
                    JsonElement root = document.RootElement;
                    requestId = ReadString(root, "requestId", 80);
                    string method = ReadString(root, "method", 80);

                    JsonElement data = await HandleRequestAsync(method, root);
                    response = new { requestId, ok = true, data };
                }
                catch (Exception exception)
                {
                    response = new
                    {
                        requestId,
                        ok = false,
                        error = SafeError(exception.Message)
                    };
                }

                await WriteResponseAsync(output, response);
            }

            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("NeoX Sentinel protocol error: " + SafeError(exception.Message));
            return 1;
        }
    }

    private static async Task<JsonElement> HandleRequestAsync(string method, JsonElement root)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("NeoX Sentinel is supported on Windows only.");

        return method switch
        {
            "get_device_health" => await GetDeviceHealthAsync(),
            "request_defender_scan" => await RequestDefenderScanAsync(ReadString(root, "path", 4096)),
            _ => throw new InvalidOperationException("Unsupported operation.")
        };
    }

    private static async Task<JsonElement> GetDeviceHealthAsync()
    {
        const string script = @"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$defender = $null
try {
  $d = Get-MpComputerStatus -ErrorAction Stop
  $defender = [pscustomobject]@{
    available = $true
    antivirusEnabled = [bool]$d.AntivirusEnabled
    realTimeProtectionEnabled = [bool]$d.RealTimeProtectionEnabled
    behaviorMonitorEnabled = [bool]$d.BehaviorMonitorEnabled
    ioavProtectionEnabled = [bool]$d.IoavProtectionEnabled
    signatureLastUpdated = if ($d.AntivirusSignatureLastUpdated) { $d.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } else { $null }
  }
} catch {
  $defender = [pscustomobject]@{ available = $false; error = 'Microsoft Defender status is unavailable through the current Windows security provider.' }
}
$firewall = $null
try {
  $firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ name = $_.Name; enabled = [bool]$_.Enabled }
  })
} catch {
  $firewall = [pscustomobject]@{ available = $false; error = 'Windows Firewall profile status is unavailable.' }
}
[pscustomobject]@{
  checkedAt = (Get-Date).ToUniversalTime().ToString('o')
  defender = $defender
  firewall = $firewall
} | ConvertTo-Json -Depth 5 -Compress
";
        string json = await RunPowerShellAsync(script, null, TimeSpan.FromSeconds(15));
        using JsonDocument document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    private static async Task<JsonElement> RequestDefenderScanAsync(string requestedPath)
    {
        string validatedPath = ValidateDownloadedFilePath(requestedPath);
        const string script = @"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$scanPath = $env:NEOX_SENTINEL_SCAN_PATH
if ([string]::IsNullOrWhiteSpace($scanPath) -or -not (Test-Path -LiteralPath $scanPath -PathType Leaf)) {
  throw 'The selected download is no longer available.'
}
Start-MpScan -ScanType CustomScan -ScanPath $scanPath -ErrorAction Stop
[pscustomobject]@{
  accepted = $true
  requestStatus = 'submitted'
  submittedAt = (Get-Date).ToUniversalTime().ToString('o')
  note = 'Windows Defender accepted the custom scan request. This response is not a clean-result verdict.'
} | ConvertTo-Json -Compress
";
        string json = await RunPowerShellAsync(script, validatedPath, TimeSpan.FromSeconds(30));
        using JsonDocument document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    private static string ValidateDownloadedFilePath(string requestedPath)
    {
        if (string.IsNullOrWhiteSpace(requestedPath))
            throw new InvalidOperationException("A downloaded file path is required.");

        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(userProfile))
            throw new InvalidOperationException("The current Windows user profile could not be resolved.");

        string downloads = Path.GetFullPath(Path.Combine(userProfile, "Downloads"))
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(requestedPath);
        }
        catch
        {
            throw new InvalidOperationException("The selected download path is invalid.");
        }

        string allowedPrefix = downloads + Path.DirectorySeparatorChar;
        if (!fullPath.StartsWith(allowedPrefix, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("For safety, this release only requests Defender scans for files inside the current user's Downloads folder.");

        if (!File.Exists(fullPath))
            throw new FileNotFoundException("The selected download is no longer available.");

        FileAttributes attributes = File.GetAttributes(fullPath);
        if ((attributes & FileAttributes.Directory) != 0 || (attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Directories and reparse-point files cannot be submitted for scanning.");

        return fullPath;
    }

    private static async Task<string> RunPowerShellAsync(string script, string? scanPath, TimeSpan timeout)
    {
        string windowsRoot = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
        string executable = Path.Combine(windowsRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(executable))
            throw new InvalidOperationException("Windows PowerShell 5.1 is unavailable.");

        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        startInfo.ArgumentList.Add("-NoLogo");
        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add(script);
        if (scanPath is not null)
            startInfo.Environment["NEOX_SENTINEL_SCAN_PATH"] = scanPath;

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
            throw new InvalidOperationException("Windows security command could not be started.");

        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
        Task<string> stderrTask = process.StandardError.ReadToEndAsync();
        using var timeoutSource = new CancellationTokenSource(timeout);
        try
        {
            await process.WaitForExitAsync(timeoutSource.Token);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException("The Windows security operation timed out.");
        }

        string stdout = await stdoutTask;
        string stderr = await stderrTask;
        if (stdout.Length > 65536)
            throw new InvalidDataException("Windows security provider returned an oversized response.");
        if (process.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(stderr)
                ? "The Windows security operation failed."
                : "The Windows security operation failed: " + stderr.Trim()[..Math.Min(stderr.Trim().Length, 300)]);

        if (string.IsNullOrWhiteSpace(stdout))
            throw new InvalidOperationException("The Windows security provider returned no result.");

        return stdout.Trim();
    }

    private static string ReadString(JsonElement root, string property, int maximumLength)
    {
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty(property, out JsonElement value) ||
            value.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Required request field is missing: " + property + ".");

        string result = value.GetString() ?? "";
        if (result.Length == 0 || result.Length > maximumLength)
            throw new InvalidDataException("Request field has an invalid length: " + property + ".");
        return result;
    }

    private static async Task WriteResponseAsync(Stream output, object response)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(response, JsonOptions);
        if (payload.Length > MaximumMessageBytes)
            throw new InvalidDataException("Native response exceeded the message-size limit.");

        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await output.WriteAsync(header);
        await output.WriteAsync(payload);
        await output.FlushAsync();
    }

    private static string SafeError(string message)
    {
        string value = string.IsNullOrWhiteSpace(message) ? "The operation failed." : message;
        string sanitized = value.Replace(Environment.NewLine, " ").Trim();
        return sanitized[..Math.Min(sanitized.Length, 500)];
    }
}
