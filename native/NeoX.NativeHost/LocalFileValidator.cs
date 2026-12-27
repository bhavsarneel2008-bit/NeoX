namespace NeoX.NativeHost;

public sealed record FileValidationResult(bool Ok, FileInfo? File, string Message);

public static class LocalFileValidator
{
    public const long MaximumFileBytes = 10L * 1024 * 1024 * 1024;

    public static FileValidationResult Validate(string? path)
    {
        if (!OperatingSystem.IsWindows())
            return new FileValidationResult(false, null, "FileGuard scanning is available only on Windows.");

        if (string.IsNullOrWhiteSpace(path) || path.Length > 4096)
            return new FileValidationResult(false, null, "The selected download path is missing or too long.");

        try
        {
            if (!Path.IsPathFullyQualified(path) ||
                path.StartsWith(@"\\", StringComparison.Ordinal) ||
                path.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                path.StartsWith(@"\\.\", StringComparison.Ordinal))
                return new FileValidationResult(false, null, "Only ordinary local absolute file paths can be scanned.");

            var fullPath = Path.GetFullPath(path);
            var root = Path.GetPathRoot(fullPath);
            if (string.IsNullOrEmpty(root) || root.Length < 3 ||
                root[1] != ':' || root[2] != Path.DirectorySeparatorChar)
                return new FileValidationResult(false, null, "The selected download must be on a local Windows drive.");

            if (fullPath[root.Length..].Contains(':'))
                return new FileValidationResult(false, null, "Alternate data stream paths are not supported.");

            var drive = new DriveInfo(root);
            if (!drive.IsReady || drive.DriveType != DriveType.Fixed)
                return new FileValidationResult(false, null, "The selected download must be stored on a ready local fixed drive.");

            var file = new FileInfo(fullPath);
            if (!file.Exists)
                return new FileValidationResult(false, null, "The selected download no longer exists.");

            if ((file.Attributes & FileAttributes.Directory) != 0)
                return new FileValidationResult(false, null, "FileGuard accepts individual files, not directories.");
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                return new FileValidationResult(false, null, "FileGuard does not scan reparse-point files.");
            if (file.Length <= 0)
                return new FileValidationResult(false, null, "The selected download is empty.");
            if (file.Length > MaximumFileBytes)
                return new FileValidationResult(false, null, "The selected download exceeds the 10 GB FileGuard scan limit.");

            // Do not follow a junction or symbolic link in any parent directory.
            for (var directory = file.Directory; directory is not null; directory = directory.Parent)
            {
                if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                    return new FileValidationResult(false, null, "The selected download is inside a reparse-point directory.");
                if (string.Equals(
                    Path.GetFullPath(directory.FullName).TrimEnd(Path.DirectorySeparatorChar),
                    root.TrimEnd(Path.DirectorySeparatorChar),
                    StringComparison.OrdinalIgnoreCase))
                    break;
            }

            return new FileValidationResult(true, file, "File path accepted.");
        }
        catch
        {
            return new FileValidationResult(false, null, "The selected download path could not be validated.");
        }
    }
}
