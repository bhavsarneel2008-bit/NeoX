using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using NeoX.NativeHost;

const string RequestId = "31f2ba5f-2e4d-4b11-9470-7c90f2a6a9b7";
const string ExtensionId = "abcdefghijklmnopabcdefghijklmnop";

var tests = new (string Name, Func<Task> Run)[]
{
    ("native frames use a little-endian byte length", TestProtocolFrame),
    ("truncated native frames are rejected", TestTruncatedFrame),
    ("oversized native frames are rejected before payload allocation", TestOversizedFrame),
    ("native host accepts only the exact registered extension origin", TestCallerVerification),
    ("status requests route and preserve the request ID", TestStatusRouting),
    ("scan requests preserve request ID and validated routing values", TestScanRouting),
    ("unknown commands and extra properties are rejected", TestStrictSchema),
    ("wrong protocol versions are rejected", TestProtocolVersion),
    ("missing request IDs, download IDs and oversized paths are rejected", TestInvalidScanRequest),
    ("request IDs must match the native-message correlation token", TestRequestIdMismatch),
    ("Defender WMI scan command encodes paths rather than injecting source", TestWmiCommandEncoding),
    ("Defender WMI command rejects oversized paths", TestWmiCommandRejectsOversizedPath),
    ("Defender WMI command uses the documented class method", TestWmiCommandShape)
};

var failed = 0;
foreach (var test in tests)
{
    try
    {
        await test.Run();
        Console.WriteLine("PASS " + test.Name);
    }
    catch (Exception exception)
    {
        failed++;
        Console.Error.WriteLine("FAIL " + test.Name + ": " + exception.Message);
    }
}

Console.WriteLine($"Native host tests: {tests.Length - failed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;

static Task TestProtocolFrame()
{
    var json = Encoding.UTF8.GetBytes("{\"type\":\"get_status\",\"protocolVersion\":1}");
    using var input = new MemoryStream();
    var header = new byte[4];
    BinaryPrimitives.WriteInt32LittleEndian(header, json.Length);
    input.Write(header);
    input.Write(json);
    input.Position = 0;

    var decoded = NativeMessagingProtocol.ReadMessage(input);
    Assert(decoded is not null && decoded.SequenceEqual(json), "The framed JSON payload did not round-trip.");

    using var output = new MemoryStream();
    NativeMessagingProtocol.WriteMessage(output, new { ok = true, status = "available" });
    var bytes = output.ToArray();
    var length = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(0, 4));
    Assert(length == bytes.Length - 4, "The output frame length was not a little-endian byte count.");
    using var parsed = JsonDocument.Parse(bytes.AsMemory(4));
    Assert(parsed.RootElement.GetProperty("ok").GetBoolean(), "The JSON response was not serialized.");
    return Task.CompletedTask;
}

static Task TestTruncatedFrame()
{
    using var input = new MemoryStream([8, 0, 0, 0, 1, 2]);
    Expect<EndOfStreamException>(() => NativeMessagingProtocol.ReadMessage(input));
    return Task.CompletedTask;
}

static Task TestOversizedFrame()
{
    using var input = new MemoryStream();
    var header = new byte[4];
    BinaryPrimitives.WriteInt32LittleEndian(header, NativeMessagingProtocol.MaximumMessageBytes + 1);
    input.Write(header);
    input.Position = 0;
    Expect<InvalidDataException>(() => NativeMessagingProtocol.ReadMessage(input));
    return Task.CompletedTask;
}

static Task TestCallerVerification()
{
    Assert(NativeHostCallerVerifier.IsAuthorized(
        ["chrome-extension://" + ExtensionId + "/", "--parent-window=0"], ExtensionId),
        "The exact configured Chrome extension origin was rejected.");
    foreach (var caller in new[]
    {
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop.evil/",
        "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/",
        "https://example.com/",
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html"
    })
    {
        Assert(!NativeHostCallerVerifier.IsAuthorized([caller], ExtensionId), "An untrusted caller was accepted.");
    }
    return Task.CompletedTask;
}

static async Task TestStatusRouting()
{
    var status = new FakeStatusProvider();
    var scanner = new FakeScanner();
    var router = new RequestRouter(status, scanner);
    using var document = JsonDocument.Parse(JsonSerializer.Serialize(new
    {
        type = "get_status", protocolVersion = 1, requestId = RequestId
    }));
    var response = await router.HandleAsync(document, RequestId);
    Assert(response.Ok && response.Status == "available", "Status response was not returned.");
    Assert(response.RequestId == RequestId, "The correlation ID was not returned.");
    Assert(status.CallCount == 1 && scanner.CallCount == 0, "The wrong service was called.");
}

static async Task TestScanRouting()
{
    var status = new FakeStatusProvider();
    var scanner = new FakeScanner();
    var router = new RequestRouter(status, scanner);
    var path = Path.Combine(Path.GetTempPath(), "NeoX", "download.exe");
    var json = JsonSerializer.Serialize(new
    {
        type = "scan_download",
        protocolVersion = 1,
        requestId = RequestId,
        downloadId = 27,
        filePath = path
    });
    using var document = JsonDocument.Parse(json);
    var response = await router.HandleAsync(document, RequestId);
    Assert(response.Status == "completed_unverified", "The scanner result was not returned.");
    Assert(response.RequestId == RequestId, "The request ID was not returned.");
    Assert(scanner.CallCount == 1 && scanner.LastDownloadId == 27 && scanner.LastPath == path,
        "The scan request was not routed with the expected values.");
}

static async Task TestStrictSchema()
{
    var router = new RequestRouter(new FakeStatusProvider(), new FakeScanner());
    using var unknown = JsonDocument.Parse("{\"type\":\"run_command\",\"protocolVersion\":1,\"requestId\":\"31f2ba5f-2e4d-4b11-9470-7c90f2a6a9b7\",\"command\":\"whoami\"}");
    using var extra = JsonDocument.Parse("{\"type\":\"get_status\",\"protocolVersion\":1,\"requestId\":\"31f2ba5f-2e4d-4b11-9470-7c90f2a6a9b7\",\"filePath\":\"C:\\\\secret\"}");
    Assert((await router.HandleAsync(unknown, RequestId)).Status == "invalid_request", "Unknown command was accepted.");
    Assert((await router.HandleAsync(extra, RequestId)).Status == "invalid_request", "Unexpected properties were accepted.");
}

static async Task TestProtocolVersion()
{
    var router = new RequestRouter(new FakeStatusProvider(), new FakeScanner());
    using var document = JsonDocument.Parse(JsonSerializer.Serialize(new
    {
        type = "get_status", protocolVersion = 2, requestId = RequestId
    }));
    Assert((await router.HandleAsync(document, RequestId)).Status == "invalid_request", "Unsupported protocol version was accepted.");
}

static async Task TestInvalidScanRequest()
{
    var router = new RequestRouter(new FakeStatusProvider(), new FakeScanner());
    using var missingId = JsonDocument.Parse(JsonSerializer.Serialize(new
    {
        type = "scan_download", protocolVersion = 1, requestId = RequestId,
        filePath = "C:\\temp\\x.exe"
    }));
    using var oversized = JsonDocument.Parse(JsonSerializer.Serialize(new
    {
        type = "scan_download", protocolVersion = 1, requestId = RequestId,
        downloadId = 5, filePath = new string('a', 4097)
    }));
    using var missingRequestId = JsonDocument.Parse("{\"type\":\"get_status\",\"protocolVersion\":1}");
    Assert((await router.HandleAsync(missingId, RequestId)).Status == "invalid_request", "A missing download ID was accepted.");
    Assert((await router.HandleAsync(oversized, RequestId)).Status == "invalid_request", "An oversized file path was accepted.");
    Assert((await router.HandleAsync(missingRequestId, RequestId)).Status == "invalid_request", "A missing request ID was accepted.");
}

static async Task TestRequestIdMismatch()
{
    var router = new RequestRouter(new FakeStatusProvider(), new FakeScanner());
    using var document = JsonDocument.Parse(JsonSerializer.Serialize(new
    {
        type = "get_status", protocolVersion = 1, requestId = Guid.NewGuid().ToString("D")
    }));
    Assert((await router.HandleAsync(document, RequestId)).Status == "invalid_request", "A mismatched request ID was accepted.");
}

static Task TestWmiCommandEncoding()
{
    const string hostilePath = @"C:\Users\Tester\Downloads\file'; exit 99; #.exe";
    var arguments = DefenderWmiScanCommand.BuildArguments(hostilePath);
    Assert(arguments.Count == 5 && arguments[3] == "-EncodedCommand", "Unexpected PowerShell argument shape.");
    var script = Encoding.Unicode.GetString(Convert.FromBase64String(arguments[4]));
    var encodedPath = Convert.ToBase64String(Encoding.UTF8.GetBytes(hostilePath));
    Assert(script.Contains(encodedPath, StringComparison.Ordinal), "The path was not encoded as data.");
    Assert(!script.Contains(hostilePath, StringComparison.Ordinal), "The raw path was interpolated into PowerShell source.");
    return Task.CompletedTask;
}
static Task TestWmiCommandRejectsOversizedPath()
{
    Expect<ArgumentException>(() => DefenderWmiScanCommand.BuildArguments(new string('a', 4097)));
    return Task.CompletedTask;
}
static Task TestWmiCommandShape()
{
    var script = Encoding.Unicode.GetString(Convert.FromBase64String(DefenderWmiScanCommand.BuildArguments(@"C:\Temp\sample.exe")[4]));
    Assert(script.Contains("Invoke-CimMethod -ClassName 'MSFT_MpScan'", StringComparison.Ordinal), "Missing documented Defender WMI class.");
    Assert(script.Contains("Namespace 'root/Microsoft/Windows/Defender'", StringComparison.Ordinal), "Incorrect Defender WMI namespace.");
    Assert(script.Contains("MethodName 'Start'", StringComparison.Ordinal), "Missing Defender WMI Start method.");
    Assert(script.Contains("ScanType = [byte]3", StringComparison.Ordinal) && script.Contains("ScanPath = $scanPath", StringComparison.Ordinal), "Missing custom scan arguments.");
    return Task.CompletedTask;
}

static void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

static void Expect<T>(Action action) where T : Exception
{
    try { action(); }
    catch (T) { return; }
    throw new InvalidOperationException("Expected " + typeof(T).Name + " was not thrown.");
}

sealed class FakeStatusProvider : IDefenderStatusProvider
{
    public int CallCount { get; private set; }

    public Task<NativeHostResponse> GetStatusAsync()
    {
        CallCount++;
        return Task.FromResult(new NativeHostResponse { Ok = true, Status = "available", Message = "Test status" });
    }
}

sealed class FakeScanner : IDefenderScanner
{
    public int CallCount { get; private set; }
    public int? LastDownloadId { get; private set; }
    public string? LastPath { get; private set; }

    public Task<NativeHostResponse> ScanDownloadAsync(int downloadId, string filePath, Action<int>? progress = null)
    {
        CallCount++;
        LastDownloadId = downloadId;
        LastPath = filePath;
        progress?.Invoke(10);
        return Task.FromResult(new NativeHostResponse
        {
            Ok = true,
            Status = "completed_unverified",
            Verdict = "unknown",
            DefenderExitCode = 0
        });
    }
}
