using System.Text.Json;

namespace NeoX.NativeHost;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        var settingsPath = Path.Combine(AppContext.BaseDirectory, "native-host-settings.json");
        NativeHostSettings? settings;
        try
        {
            await using var settingsStream = File.OpenRead(settingsPath);
            settings = await JsonSerializer.DeserializeAsync<NativeHostSettings>(settingsStream).ConfigureAwait(false);
        }
        catch
        {
            Console.Error.WriteLine("NeoX Native Host is not registered with a valid extension ID.");
            return 2;
        }

        // Verify Chrome's caller origin independently of the native-host manifest.
        if (!NativeHostCallerVerifier.IsAuthorized(args, settings?.AllowedExtensionId))
        {
            Console.Error.WriteLine("NeoX Native Host rejected an unrecognized extension caller.");
            return 3;
        }

        var input = Console.OpenStandardInput();
        var output = Console.OpenStandardOutput();
        var runner = new ProcessCommandRunner();
        var router = new RequestRouter(
            new DefenderStatusProvider(runner),
            new DefenderScanner(runner, new PowerShellExecutableLocator()));

        try
        {
            while (true)
            {
                byte[]? payload;
                try
                {
                    payload = NativeMessagingProtocol.ReadMessage(input);
                }
                catch
                {
                    NativeMessagingProtocol.WriteMessage(output, new NativeHostResponse
                    {
                        Ok = false,
                        Status = "invalid_frame",
                        Message = "The Chrome Native Messaging frame was invalid or truncated."
                    });
                    return 1;
                }

                if (payload is null) return 0;

                NativeHostResponse response;
                string requestId = string.Empty;
                try
                {
                    using var document = JsonDocument.Parse(payload, new JsonDocumentOptions
                    {
                        AllowTrailingCommas = false,
                        CommentHandling = JsonCommentHandling.Disallow,
                        MaxDepth = 8
                    });

                    if (document.RootElement.ValueKind == JsonValueKind.Object &&
                        document.RootElement.TryGetProperty("requestId", out var id) &&
                        id.ValueKind == JsonValueKind.String)
                    {
                        requestId = id.GetString() ?? string.Empty;
                    }

                    response = await router.HandleAsync(document, requestId, elapsedSeconds =>
                    {
                        NativeMessagingProtocol.WriteMessage(output, new NativeHostProgress
                        {
                            RequestId = requestId,
                            ElapsedSeconds = elapsedSeconds
                        });
                    }).ConfigureAwait(false);
                }
                catch (JsonException)
                {
                    response = new NativeHostResponse
                    {
                        Ok = false,
                        Status = "invalid_request",
                        Message = "The native request was not valid JSON.",
                        RequestId = requestId
                    };
                }
                catch
                {
                    response = new NativeHostResponse
                    {
                        Ok = false,
                        Status = "internal_error",
                        Message = "NeoX FileGuard encountered an internal error.",
                        RequestId = requestId
                    };
                }

                NativeMessagingProtocol.WriteMessage(output, response);
            }
        }
        catch (Exception exception)
        {
            // Native Messaging requires stdout to contain protocol frames only.
            Console.Error.WriteLine("NeoX Native Host stopped: " + exception.GetType().Name);
            return 1;
        }
    }
}
