using System.Buffers.Binary;
using System.Text.Json;

namespace NeoX.NativeHost;

public static class NativeMessagingProtocol
{
    public const int MaximumMessageBytes = 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 8
    };

    public static byte[]? ReadMessage(Stream input, int maximumBytes = MaximumMessageBytes)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (maximumBytes is < 1 or > MaximumMessageBytes)
            throw new ArgumentOutOfRangeException(nameof(maximumBytes));

        var header = new byte[sizeof(int)];
        var first = input.ReadByte();
        if (first < 0) return null;
        header[0] = (byte)first;
        ReadExactly(input, header, 1, header.Length - 1);

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length < 1 || length > maximumBytes)
            throw new InvalidDataException("The native message length is invalid.");

        var payload = new byte[length];
        ReadExactly(input, payload, 0, length);
        return payload;
    }

    public static void WriteMessage(Stream output, object message)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(message);

        var payload = JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions);
        if (payload.Length < 1 || payload.Length > MaximumMessageBytes)
            throw new InvalidDataException("The native response exceeds the supported message size.");

        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        output.Write(header, 0, header.Length);
        output.Write(payload, 0, payload.Length);
        output.Flush();
    }

    private static void ReadExactly(Stream input, byte[] buffer, int offset, int count)
    {
        var readTotal = 0;
        while (readTotal < count)
        {
            var read = input.Read(buffer, offset + readTotal, count - readTotal);
            if (read == 0) throw new EndOfStreamException("The native message was truncated.");
            readTotal += read;
        }
    }
}
