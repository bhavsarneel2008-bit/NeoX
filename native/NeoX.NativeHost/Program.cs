using System.Text.Json;

namespace NeoX.NativeHost;

internal static class Program
{
    private static async Task<int> Main()
    {
        var input = Console.OpenStandardInput();
        var output = Console.OpenStandardOutput();
        var runner = new ProcessCommandRunner();
        var router = new RequestRouter(
            new DefenderStatusProvider(runner),
            new DefenderScanner(runner, new DefenderExecutableLocator()));

        try
        {
            while (true)
            {
                byte[]? payload;
                try
                {
                    payload = NativeMessagingProtocol.ReadMessage(input);
                }
                catch (Exception)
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
                try
                {
                    using var document = JsonDocument.Parse(payload, new JsonDocumentOptions
                    {
                        AllowTrailingCommas = false,
                        CommentHandling = JsonCommentHandling.Disallow,
                        MaxDepth = 8
                    });

                    response = await router.HandleAsync(document, elapsedSeconds =>
                    {
                        NativeMessagingProtocol.WriteMessage(output, new NativeHostProgress
                        {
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
                        Message = "The native request was not valid JSON."
                    };
                }
                catch (Exception)
                {
                    response = new NativeHostResponse
                    {
                        Ok = false,
                        Status = "internal_error",
                        Message = "NeoX FileGuard encountered an internal error."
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
