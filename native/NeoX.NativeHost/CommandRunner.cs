using System.Diagnostics;
using System.Text;

namespace NeoX.NativeHost;

public interface ICommandRunner
{
    Task<CommandResult> RunAsync(
        string executable,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        Action<int>? progress = null);
}

public sealed class ProcessCommandRunner : ICommandRunner
{
    private const int MaximumCapturedCharacters = 64 * 1024;

    public async Task<CommandResult> RunAsync(
        string executable,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        Action<int>? progress = null)
    {
        if (string.IsNullOrWhiteSpace(executable))
            throw new ArgumentException("An executable path is required.", nameof(executable));
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout));

        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        foreach (var argument in arguments)
        {
            if (argument is null) throw new ArgumentException("Command arguments cannot be null.", nameof(arguments));
            startInfo.ArgumentList.Add(argument);
        }

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
            throw new InvalidOperationException("The security process could not be started.");

        var stdoutTask = ReadBoundedAsync(process.StandardOutput);
        var stderrTask = ReadBoundedAsync(process.StandardError);
        var stopwatch = Stopwatch.StartNew();
        var nextProgress = 10;
        var timedOut = false;

        while (!process.HasExited)
        {
            if (stopwatch.Elapsed >= timeout)
            {
                timedOut = true;
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                    // The process exited between the timeout check and Kill.
                }
                catch (System.ComponentModel.Win32Exception)
                {
                    // Wait below and report the timeout conservatively.
                }
                break;
            }

            if (progress is not null && stopwatch.Elapsed.TotalSeconds >= nextProgress)
            {
                try { progress((int)stopwatch.Elapsed.TotalSeconds); }
                catch { /* Progress reporting must not interrupt a Defender scan. */ }
                nextProgress += 10;
            }

            await Task.Delay(250).ConfigureAwait(false);
        }

        try
        {
            await process.WaitForExitAsync().ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            // No running process remains.
        }

        var stdout = await stdoutTask.ConfigureAwait(false);
        _ = await stderrTask.ConfigureAwait(false);
        return new CommandResult(timedOut ? -1 : process.ExitCode, stdout, timedOut);
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader)
    {
        var output = new StringBuilder();
        var buffer = new char[4096];
        while (true)
        {
            var read = await reader.ReadAsync(buffer.AsMemory(0, buffer.Length)).ConfigureAwait(false);
            if (read == 0) break;

            var remaining = MaximumCapturedCharacters - output.Length;
            if (remaining > 0)
                output.Append(buffer, 0, Math.Min(read, remaining));
            // Continue draining after the capture limit so the child cannot block on a full pipe.
        }
        return output.ToString();
    }
}
