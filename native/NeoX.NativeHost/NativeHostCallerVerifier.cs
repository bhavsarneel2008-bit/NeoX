namespace NeoX.NativeHost;

public static class NativeHostCallerVerifier
{
    public static bool IsAuthorized(string[]? arguments, string? allowedExtensionId)
    {
        if (arguments is null || arguments.Length == 0 ||
            string.IsNullOrWhiteSpace(allowedExtensionId) ||
            allowedExtensionId.Length != 32 ||
            allowedExtensionId.Any(character => character is < 'a' or > 'p'))
        {
            return false;
        }

        var expectedOrigin = "chrome-extension://" + allowedExtensionId + "/";
        return string.Equals(arguments[0], expectedOrigin, StringComparison.Ordinal);
    }
}
