using System.Text.Json;

namespace NeoX.NativeHost;

public sealed class RequestRouter(
    IDefenderStatusProvider statusProvider,
    IDefenderScanner scanner)
{
    public async Task<NativeHostResponse> HandleAsync(
        JsonDocument document,
        string requestId,
        Action<int>? progress = null)
    {
        if (document.RootElement.ValueKind != JsonValueKind.Object ||
            !Guid.TryParseExact(requestId, "D", out _))
            return InvalidRequest(requestId);

        var root = document.RootElement;
        if (!TryReadString(root, "type", out var type) ||
            !root.TryGetProperty("protocolVersion", out var version) ||
            version.ValueKind != JsonValueKind.Number ||
            !version.TryGetInt32(out var protocolVersion) ||
            protocolVersion != 1)
            return InvalidRequest(requestId);

        var allowed = type switch
        {
            "get_status" => new HashSet<string>(StringComparer.Ordinal)
                { "type", "protocolVersion", "requestId" },
            "scan_download" => new HashSet<string>(StringComparer.Ordinal)
                { "type", "protocolVersion", "requestId", "downloadId", "filePath" },
            _ => null
        };

        if (allowed is null ||
            root.EnumerateObject().Any(property => !allowed.Contains(property.Name)) ||
            !TryReadString(root, "requestId", out var suppliedRequestId) ||
            !string.Equals(suppliedRequestId, requestId, StringComparison.Ordinal))
            return InvalidRequest(requestId);

        if (type == "get_status")
        {
            if (root.EnumerateObject().Count() != 3) return InvalidRequest(requestId);
            var status = await statusProvider.GetStatusAsync().ConfigureAwait(false);
            return status with { RequestId = requestId };
        }

        if (root.EnumerateObject().Count() != 5 ||
            !root.TryGetProperty("downloadId", out var idElement) ||
            idElement.ValueKind != JsonValueKind.Number ||
            !idElement.TryGetInt32(out var downloadId) ||
            downloadId <= 0 ||
            !TryReadString(root, "filePath", out var filePath) ||
            string.IsNullOrWhiteSpace(filePath) ||
            filePath.Length > 4096)
            return InvalidRequest(requestId);

        var scan = await scanner.ScanDownloadAsync(downloadId, filePath, progress).ConfigureAwait(false);
        return scan with { RequestId = requestId };
    }

    private static bool TryReadString(JsonElement root, string name, out string value)
    {
        value = string.Empty;
        if (!root.TryGetProperty(name, out var element) || element.ValueKind != JsonValueKind.String)
            return false;
        value = element.GetString() ?? string.Empty;
        return value.Length > 0;
    }

    private static NativeHostResponse InvalidRequest(string? requestId) =>
        new()
        {
            Ok = false,
            Status = "invalid_request",
            Message = "The native request does not match the supported NeoX FileGuard protocol.",
            RequestId = requestId
        };
}
