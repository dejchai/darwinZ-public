using System.Net;
using System.Text.Json;
using DarwinZ.Core.Contracts;

namespace DarwinZ.Windows.VirusTotal;

public sealed class VirusTotalClient : IVirusTotalClient
{
    public const int MaxResponseBytes = 4 * 1024 * 1024;
    public const int MaxRequestsPerMinute = 4;
    public const int MaxRequestsPerUtcDay = 500;
    public static readonly TimeSpan MinRequestInterval = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(20);

    private readonly HttpClient _http;
    private readonly ICredentialStore _credentialStore;
    private readonly IClock _clock;
    private readonly SemaphoreSlim _schedulerLock = new(1, 1);
    private readonly Queue<DateTimeOffset> _recentRequests = new();
    private readonly Dictionary<(string Sha256, long KeyGen), VtResult> _cache = new();
    private readonly Dictionary<string, Task<VtResult>> _inFlight = new(StringComparer.OrdinalIgnoreCase);

    private long _keyGeneration = 1;
    private DateTimeOffset? _lastRequestUtc;
    private DateTimeOffset? _rateLimitedUntilUtc;
    private DateOnly _currentUtcDay;
    private int _dailyCount;

    public VirusTotalClient(HttpClient httpClient, ICredentialStore credentialStore, IClock clock)
    {
        _http = httpClient;
        _credentialStore = credentialStore;
        _clock = clock;
        _currentUtcDay = DateOnly.FromDateTime(_clock.UtcNow.UtcDateTime);
    }

    public static HttpClient CreateDefaultHttpClient()
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false
        };
        return new HttpClient(handler)
        {
            Timeout = RequestTimeout
        };
    }

    public void InvalidateCacheAndCancelPending()
    {
        lock (_cache)
        {
            _keyGeneration++;
            _cache.Clear();
            _inFlight.Clear();
            _rateLimitedUntilUtc = null;
        }
    }

    public async Task<VtResult> LookupAsync(
        string sha256,
        bool forceRefresh,
        Action<VtResult>? onStateChanged,
        CancellationToken ct)
    {
        string normalized = sha256.ToLowerInvariant();
        string? apiKey = _credentialStore.GetKey();
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return new VtResult(VtStatus.NotConfigured, null, null, false, null, null, "Not configured.");
        }

        long keyGen;
        Task<VtResult> task;
        bool isOwner = false;
        lock (_cache)
        {
            keyGen = _keyGeneration;
            if (!forceRefresh && _cache.TryGetValue((normalized, keyGen), out var cached))
            {
                if (cached.RetrievedAtUtc.HasValue && _clock.UtcNow - cached.RetrievedAtUtc.Value <= CacheTtl)
                {
                    return cached with { IsCached = true };
                }
                _cache.Remove((normalized, keyGen));
            }

            if (_inFlight.TryGetValue(normalized, out var existingTask))
            {
                task = existingTask;
            }
            else
            {
                task = ExecuteLookupAsync(normalized, apiKey, keyGen, onStateChanged, ct);
                _inFlight[normalized] = task;
                isOwner = true;
            }
        }

        try
        {
            return await task.ConfigureAwait(false);
        }
        finally
        {
            if (isOwner)
            {
                lock (_cache)
                {
                    if (_inFlight.TryGetValue(normalized, out var current) && ReferenceEquals(current, task))
                    {
                        _inFlight.Remove(normalized);
                    }
                }
            }
        }
    }

    private async Task<VtResult> ExecuteLookupAsync(
        string sha256,
        string apiKey,
        long keyGen,
        Action<VtResult>? onStateChanged,
        CancellationToken ct)
    {
        try
        {
            await _schedulerLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var now = _clock.UtcNow;
                var today = DateOnly.FromDateTime(now.UtcDateTime);
                if (today != _currentUtcDay)
                {
                    _currentUtcDay = today;
                    _dailyCount = 0;
                }

                if (_dailyCount >= MaxRequestsPerUtcDay)
                {
                    return new VtResult(VtStatus.RateLimited, null, null, false, 429, "QuotaExceededError", "Daily session limit (500) reached.");
                }

                if (_rateLimitedUntilUtc.HasValue && now < _rateLimitedUntilUtc.Value)
                {
                    onStateChanged?.Invoke(new VtResult(
                        VtStatus.RateLimitWait,
                        null,
                        null,
                        false,
                        429,
                        null,
                        $"Rate-limit wait until {_rateLimitedUntilUtc.Value:HH:mm:ss} UTC.",
                        _rateLimitedUntilUtc));

                    var wait = _rateLimitedUntilUtc.Value - now;
                    if (wait > TimeSpan.Zero)
                    {
                        await Task.Delay(wait, ct).ConfigureAwait(false);
                    }
                }

                now = _clock.UtcNow;
                while (_recentRequests.Count > 0 && now - _recentRequests.Peek() >= TimeSpan.FromSeconds(60))
                {
                    _recentRequests.Dequeue();
                }

                TimeSpan delay = TimeSpan.Zero;
                if (_recentRequests.Count >= MaxRequestsPerMinute)
                {
                    var oldest = _recentRequests.Peek();
                    var windowWait = oldest.AddSeconds(60) - now;
                    if (windowWait > delay)
                    {
                        delay = windowWait;
                    }
                }

                if (_lastRequestUtc.HasValue)
                {
                    var intervalWait = _lastRequestUtc.Value + MinRequestInterval - now;
                    if (intervalWait > delay)
                    {
                        delay = intervalWait;
                    }
                }

                if (delay > TimeSpan.Zero)
                {
                    var until = now + delay;
                    onStateChanged?.Invoke(new VtResult(
                        VtStatus.RateLimitWait,
                        null,
                        null,
                        false,
                        null,
                        null,
                        $"Rate-limit wait ({Math.Ceiling(delay.TotalSeconds)}s).",
                        until));

                    await Task.Delay(delay, ct).ConfigureAwait(false);
                }

                onStateChanged?.Invoke(new VtResult(VtStatus.Fetching, null, null, false, null, null, "Fetching VirusTotal report..."));

                var reqTime = _clock.UtcNow;
                _recentRequests.Enqueue(reqTime);
                _lastRequestUtc = reqTime;
                _dailyCount++;

                using var request = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{sha256}");
                request.Headers.Add("x-apikey", apiKey);

                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(RequestTimeout);

                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);
                var result = await ParseResponseAsync(response, sha256, timeoutCts.Token).ConfigureAwait(false);

                if (result.Status is VtStatus.Available or VtStatus.PartialReport or VtStatus.NoReportFound)
                {
                    lock (_cache)
                    {
                        if (_keyGeneration == keyGen)
                        {
                            _cache[(sha256, keyGen)] = result;
                        }
                    }
                }

                return result;
            }
            finally
            {
                _schedulerLock.Release();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return new VtResult(VtStatus.Cancelled, null, null, false, null, null, "Cancelled.");
        }
        catch (OperationCanceledException)
        {
            return new VtResult(VtStatus.Timeout, null, null, false, null, null, "Request timed out.");
        }
        catch (HttpRequestException)
        {
            return new VtResult(VtStatus.NetworkError, null, null, false, null, null, "Network or TLS error.");
        }
        finally
        {
            lock (_cache)
            {
                _inFlight.Remove(sha256);
            }
        }
    }

    private async Task<VtResult> ParseResponseAsync(HttpResponseMessage response, string expectedSha256, CancellationToken ct)
    {
        int statusCode = (int)response.StatusCode;
        var retrievedAt = _clock.UtcNow;

        if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            var retryAfter = ResolveRetryAfter(response, retrievedAt);
            _rateLimitedUntilUtc = retryAfter;
            return new VtResult(VtStatus.RateLimited, null, null, false, 429, "QuotaExceededError", $"Rate limit or quota reached. Retry after {retryAfter:HH:mm:ss} UTC.", retryAfter);
        }

        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return new VtResult(VtStatus.NoReportFound, null, retrievedAt, false, 404, "NotFoundError", "No report found.");
        }

        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            return new VtResult(VtStatus.AuthFailed, null, null, false, 401, null, "Authentication failed; key/account issue.");
        }

        if (response.StatusCode == HttpStatusCode.Forbidden)
        {
            return new VtResult(VtStatus.Forbidden, null, null, false, 403, null, "Access forbidden.");
        }

        if (response.StatusCode == HttpStatusCode.BadRequest)
        {
            return new VtResult(VtStatus.RequestRejected, null, null, false, 400, null, "Request rejected.");
        }

        if (statusCode >= 500)
        {
            return new VtResult(VtStatus.ServiceUnavailable, null, null, false, statusCode, null, "Service unavailable.");
        }

        if (!response.IsSuccessStatusCode)
        {
            return new VtResult(VtStatus.Error, null, null, false, statusCode, null, $"HTTP {statusCode} error.");
        }

        byte[] bodyBytes = await ReadBoundedBytesAsync(response.Content, MaxResponseBytes, ct).ConfigureAwait(false);
        if (bodyBytes.Length == 0)
        {
            return new VtResult(VtStatus.InvalidResponse, null, null, false, statusCode, null, "Invalid response.");
        }

        try
        {
            using var doc = JsonDocument.Parse(bodyBytes);
            var root = doc.RootElement;
            if (!root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object)
            {
                return new VtResult(VtStatus.InvalidResponse, null, null, false, statusCode, null, "Invalid response schema.");
            }

            string? type = data.TryGetProperty("type", out var typeProp) ? typeProp.GetString() : null;
            string? id = data.TryGetProperty("id", out var idProp) ? idProp.GetString() : null;
            if (!string.Equals(type, "file", StringComparison.Ordinal) ||
                !string.Equals(id, expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                return new VtResult(VtStatus.InvalidResponse, null, null, false, statusCode, null, "Response identity mismatch.");
            }

            if (!data.TryGetProperty("attributes", out var attrs) || attrs.ValueKind != JsonValueKind.Object)
            {
                return new VtResult(VtStatus.PartialReport, new VtReportData(expectedSha256, new Dictionary<string, int>(), null, null, null, null, null, null, null, null, null, Array.Empty<VtEngineResult>()), retrievedAt, false, statusCode, null, "Partial report.");
            }

            if (attrs.TryGetProperty("sha256", out var attrSha) &&
                attrSha.ValueKind == JsonValueKind.String &&
                !string.Equals(attrSha.GetString(), expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                return new VtResult(VtStatus.InvalidResponse, null, null, false, statusCode, null, "Attribute SHA-256 mismatch.");
            }

            var stats = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            int? totalOutcomes = null;
            int? malicious = null;
            int? suspicious = null;
            bool isPartial = false;

            if (attrs.TryGetProperty("last_analysis_stats", out var statsElem) && statsElem.ValueKind == JsonValueKind.Object)
            {
                long sum = 0;
                foreach (var prop in statsElem.EnumerateObject())
                {
                    if (prop.Value.ValueKind == JsonValueKind.Number && prop.Value.TryGetInt32(out int val) && val >= 0)
                    {
                        stats[prop.Name] = val;
                        sum += val;
                    }
                }
                totalOutcomes = sum > 0 && sum <= int.MaxValue ? (int)sum : null;
                if (stats.TryGetValue("malicious", out int m)) malicious = m;
                if (stats.TryGetValue("suspicious", out int s)) suspicious = s;
            }
            else
            {
                isPartial = true;
            }

            int? reputation = attrs.TryGetProperty("reputation", out var repElem) && repElem.TryGetInt32(out int r) ? r : null;
            int? harmlessVotes = null;
            int? maliciousVotes = null;
            if (attrs.TryGetProperty("total_votes", out var votesElem) && votesElem.ValueKind == JsonValueKind.Object)
            {
                if (votesElem.TryGetProperty("harmless", out var hv) && hv.TryGetInt32(out int hvi)) harmlessVotes = hvi;
                if (votesElem.TryGetProperty("malicious", out var mv) && mv.TryGetInt32(out int mvi)) maliciousVotes = mvi;
            }

            DateTimeOffset? lastAnalysis = attrs.TryGetProperty("last_analysis_date", out var lad) &&
                lad.ValueKind == JsonValueKind.Number &&
                lad.TryGetInt64(out long unix) &&
                unix is >= -62135596800L and <= 253402300799L
                ? DateTimeOffset.FromUnixTimeSeconds(unix)
                : null;
            long? vtSize = attrs.TryGetProperty("size", out var sz) && sz.TryGetInt64(out long sizeVal) ? sizeVal : null;
            string? meaningfulName = attrs.TryGetProperty("meaningful_name", out var mn) ? mn.GetString() : null;

            var engines = new List<VtEngineResult>();
            if (attrs.TryGetProperty("last_analysis_results", out var resElem) && resElem.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in resElem.EnumerateObject())
                {
                    if (prop.Value.ValueKind != JsonValueKind.Object) continue;
                    string cat = prop.Value.TryGetProperty("category", out var c) ? c.GetString() ?? "unknown" : "unknown";
                    string? res = prop.Value.TryGetProperty("result", out var rProp) && rProp.ValueKind == JsonValueKind.String ? rProp.GetString() : null;
                    string? ver = prop.Value.TryGetProperty("engine_version", out var vProp) && vProp.ValueKind == JsonValueKind.String ? vProp.GetString() : null;
                    string? upd = prop.Value.TryGetProperty("engine_update", out var uProp) && uProp.ValueKind == JsonValueKind.String ? uProp.GetString() : null;
                    engines.Add(new VtEngineResult(prop.Name, cat, res, ver, upd));
                }
            }
            else
            {
                isPartial = true;
            }

            engines.Sort((a, b) =>
            {
                int cmp = string.Compare(a.Category, b.Category, StringComparison.OrdinalIgnoreCase);
                return cmp != 0 ? cmp : string.Compare(a.EngineName, b.EngineName, StringComparison.OrdinalIgnoreCase);
            });

            var reportData = new VtReportData(
                expectedSha256,
                stats,
                totalOutcomes,
                malicious,
                suspicious,
                reputation,
                harmlessVotes,
                maliciousVotes,
                lastAnalysis,
                vtSize,
                meaningfulName,
                engines);

            return new VtResult(
                isPartial ? VtStatus.PartialReport : VtStatus.Available,
                reportData,
                retrievedAt,
                false,
                statusCode,
                null,
                isPartial ? "Partial report." : "Report available.");
        }
        catch (JsonException)
        {
            return new VtResult(VtStatus.InvalidResponse, null, null, false, statusCode, null, "Malformed JSON response.");
        }
    }

    private static DateTimeOffset ResolveRetryAfter(HttpResponseMessage response, DateTimeOffset now)
    {
        if (response.Headers.RetryAfter?.Delta is { } delta && delta > TimeSpan.Zero)
        {
            return now + delta;
        }
        if (response.Headers.RetryAfter?.Date is { } date && date > now)
        {
            return date;
        }
        return now.AddSeconds(60);
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        while (true)
        {
            int read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read == 0) break;
            total += read;
            if (total > maxBytes)
            {
                return Array.Empty<byte>();
            }
            ms.Write(buffer, 0, read);
        }
        return ms.ToArray();
    }
}
