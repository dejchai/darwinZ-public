using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace DarwinZ.Windows.Intake;

public sealed record IpcPathMessage(IReadOnlyList<string> Paths);

public sealed class SingleInstanceIpc : IDisposable
{
    public const int MaxMessageBytes = 64 * 1024;
    public const int MaxPathsPerMessage = 200;

    private readonly string _pipeName;
    private readonly Mutex _mutex;
    private CancellationTokenSource? _serverCts;

    public SingleInstanceIpc(string? pipeNameOverride = null)
    {
        string user = Environment.UserName.Replace('\\', '_');
        int sessionId = System.Diagnostics.Process.GetCurrentProcess().SessionId;
        _pipeName = pipeNameOverride ?? $"darwinZ-ipc-{sessionId}-{user}";
        _mutex = new Mutex(true, $"Local\\{_pipeName}-mutex", out bool createdNew);
        IsPrimaryInstance = createdNew;
    }

    public bool IsPrimaryInstance { get; }

    public void StartServer(Action<IReadOnlyList<string>> onPathsReceived)
    {
        if (!IsPrimaryInstance)
        {
            return;
        }

        _serverCts = new CancellationTokenSource();
        _ = Task.Run(() => ListenLoopAsync(onPathsReceived, _serverCts.Token));
    }

    public async Task<bool> TrySendPathsAsync(IReadOnlyList<string> paths, CancellationToken ct = default)
    {
        if (paths.Count == 0 || paths.Count > MaxPathsPerMessage)
        {
            return false;
        }

        string json = JsonSerializer.Serialize(new IpcPathMessage(paths));
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        if (bytes.Length > MaxMessageBytes)
        {
            return false;
        }

        try
        {
            using var client = new NamedPipeClientStream(".", _pipeName, PipeDirection.Out, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await client.ConnectAsync(2000, ct).ConfigureAwait(false);
            await client.WriteAsync(bytes, ct).ConfigureAwait(false);
            await client.FlushAsync(ct).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private async Task ListenLoopAsync(Action<IReadOnlyList<string>> onPathsReceived, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var server = new NamedPipeServerStream(
                    _pipeName,
                    PipeDirection.In,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);

                using var ms = new MemoryStream();
                byte[] buffer = new byte[4096];
                int total = 0;
                while (true)
                {
                    int read = await server.ReadAsync(buffer, ct).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }
                    total += read;
                    if (total > MaxMessageBytes)
                    {
                        total = -1;
                        break;
                    }
                    ms.Write(buffer, 0, read);
                }

                if (total > 0)
                {
                    var msg = JsonSerializer.Deserialize<IpcPathMessage>(ms.ToArray());
                    if (msg?.Paths is { Count: > 0 and <= MaxPathsPerMessage })
                    {
                        onPathsReceived(msg.Paths);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
            }
        }
    }

    public void Dispose()
    {
        _serverCts?.Cancel();
        _serverCts?.Dispose();
        if (IsPrimaryInstance)
        {
            try
            {
                _mutex.ReleaseMutex();
            }
            catch
            {
            }
        }
        _mutex.Dispose();
    }
}
