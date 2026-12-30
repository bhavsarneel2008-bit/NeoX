namespace NeoX.NativeHost;

public interface IDefenderExecutableLocator
{
    string? FindMpCmdRun();
}

public sealed class DefenderExecutableLocator : IDefenderExecutableLocator
{
    public string? FindMpCmdRun()
    {
        if (!OperatingSystem.IsWindows()) return null;

        var commonData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var platformRoot = Path.Combine(
            commonData,
            "Microsoft",
            "Windows Defender",
            "Platform");

        if (Directory.Exists(platformRoot))
        {
            try
            {
                var candidates = Directory.EnumerateDirectories(platformRoot)
                    .Select(directory => new FileInfo(Path.Combine(directory, "MpCmdRun.exe")))
                    .Where(info => info.Exists)
                    .OrderByDescending(info => info.LastWriteTimeUtc);

                foreach (var candidate in candidates)
                {
                    if (IsRegularExecutable(candidate.FullName)) return candidate.FullName;
                }
            }
            catch (UnauthorizedAccessException)
            {
                // Fall through to the inbox Defender installation.
            }
            catch (IOException)
            {
                // Fall through to the inbox Defender installation.
            }
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var inboxPath = Path.Combine(programFiles, "Windows Defender", "MpCmdRun.exe");
        return IsRegularExecutable(inboxPath) ? inboxPath : null;
    }

    private static bool IsRegularExecutable(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            var attributes = File.GetAttributes(path);
            return (attributes & FileAttributes.Directory) == 0 &&
                (attributes & FileAttributes.ReparsePoint) == 0;
        }
        catch
        {
            return false;
        }
    }
}
