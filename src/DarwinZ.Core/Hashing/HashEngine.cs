using System.Security.Cryptography;
using DarwinZ.Core.Contracts;

namespace DarwinZ.Core.Hashing;

public sealed class HashEngine : IHashEngine
{
    private const int BufferSizeBytes = 1024 * 1024;
    private readonly IClock _clock;

    public HashEngine(IClock clock)
    {
        _clock = clock;
    }

    public async Task<HashResult> ComputeAsync(
        string path,
        IProgress<HashProgress>? progress,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return new HashResult(false, null, 0, _clock.UtcNow, "File path is empty.");
        }

        try
        {
            var initialInfo = new FileInfo(path);
            if (!initialInfo.Exists)
            {
                return new HashResult(false, null, 0, _clock.UtcNow, "File not found.");
            }

            long initialLength = initialInfo.Length;
            DateTime initialWriteUtc = initialInfo.LastWriteTimeUtc;

            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                BufferSizeBytes,
                FileOptions.SequentialScan | FileOptions.Asynchronous);

            using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
            using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            byte[] buffer = new byte[BufferSizeBytes];
            long totalRead = 0;

            progress?.Report(new HashProgress(0, initialLength));

            while (true)
            {
                ct.ThrowIfCancellationRequested();
                int bytesRead = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (bytesRead == 0)
                {
                    break;
                }

                md5.AppendData(buffer, 0, bytesRead);
                sha1.AppendData(buffer, 0, bytesRead);
                sha256.AppendData(buffer, 0, bytesRead);

                totalRead += bytesRead;
                progress?.Report(new HashProgress(totalRead, initialLength));
            }

            var finalInfo = new FileInfo(path);
            if (!finalInfo.Exists ||
                finalInfo.Length != initialLength ||
                finalInfo.LastWriteTimeUtc != initialWriteUtc ||
                totalRead != initialLength)
            {
                return new HashResult(false, null, totalRead, _clock.UtcNow, "File changed while reading.");
            }

            var hashes = new HashSetValues(
                Convert.ToHexStringLower(md5.GetHashAndReset()),
                Convert.ToHexStringLower(sha1.GetHashAndReset()),
                Convert.ToHexStringLower(sha256.GetHashAndReset()));

            return new HashResult(true, hashes, totalRead, _clock.UtcNow, null);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (UnauthorizedAccessException)
        {
            return new HashResult(false, null, 0, _clock.UtcNow, "Access denied.");
        }
        catch (IOException ex)
        {
            return new HashResult(false, null, 0, _clock.UtcNow, $"Read failed: {ex.Message}");
        }
    }
}
