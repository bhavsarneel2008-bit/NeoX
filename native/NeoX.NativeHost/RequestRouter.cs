using System.Text.Json;

namespace NeoX.NativeHost;

public sealed class RequestRouter(
    IDefenderStatusProvider statusProvider,
    IDefenderScanner scanner)
{
    public async Task<NativeHostResponse> HandleAsync(
        JsonDocument document,
        Action<int>? progress = null)
    {
        if (document.RootElement.ValueKind != JsonValueKind.Object)
            return InvalidRequest();

        var root = document.RootElement;
        if (!TryReadString(root, "type", out var type) ||
            !root.TryGetProperty("protocolVersion", out var version) ||
            version.ValueKind != JsonValueKind.Number ||
            !version.TryGetInt32(out var protocolVersion) ||
            protocolVersion != 1)
            return InvalidRequest();

        var allowed = type switch
        {
            "get_status" => new HashSet<string>(StringComparer.Ordinal) { "type", "protocolVersion" },
            "scan_download" => new HashSet<string>(StringComparer.Ordinal) { "type", "protocolVersion", "downloadId", "filePath" },
            _ => null
        };

        if (allowed is null || root.EnumerateObject().Any(property => !allowed.Contains(property.Name)))
            return InvalidRequest();

        if (type == "get_status")
        {
            if (root.EnumerateObject().Count() != 2) return InvalidRequest();
            return await statusProvider.GetStatusAsync().ConfigureAwait(false);
        }

        if (root.EnumerateObject().Count() != 4 ||
            !root.TryGetProperty("downloadId", out var idElement) ||
            idElement.ValueKind != JsonValueKind.Number ||
            !idElement.TryGetInt32(out var downloadId) ||
            downloadId <= 0 ||
            !TryReadString(root, "filePath", out var filePath) ||
            string.IsNullOrWhiteSpace(filePath) ||
            filePath.Length > 4096)
            return InvalidRequest();

        return await scanner.ScanDownloadAsync(downloadId, filePath, progress).ConfigureAwait(false);
    }

    private static bool TryReadString(JsonElement root, string name, out string value)
    {
        value = string.Empty;
        if (!root.TryGetProperty(name, out var element) || element.ValueKind != JsonValueKind.String)
            return false;
        value = element.GetString() ?? string.Empty;
        return value.Length > 0;
    }

    private static NativeHostResponse InvalidRequest() =>
        new()
        {
            Ok = false,
            Status = "invalid_request",
            Message = "The native request does not match the supported NeoX FileGuard protocol."
        };
}
