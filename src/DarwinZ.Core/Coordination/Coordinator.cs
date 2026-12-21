using System.Collections.Concurrent;
using DarwinZ.Core.Contracts;

namespace DarwinZ.Core.Coordination;

public sealed record IntakeRejection(string InputPath, string Reason);

public sealed class Coordinator : IDisposable
{
    private readonly IHashEngine _hashEngine;
    private readonly IReferenceVerifier _verifier;
    private readonly IVirusTotalClient _vtClient;
    private readonly ICredentialStore _credentialStore;
    private readonly IClock _clock;
    private readonly object _gate = new();
    private readonly List<FileQueueItem> _items = new();
    private readonly Queue<(Guid Id, long Generation)> _hashQueue = new();
    private readonly Dictionary<Guid, CancellationTokenSource> _hashCts = new();
    private readonly Dictionary<Guid, CancellationTokenSource> _vtCts = new();
    private bool _isHashingRunning;
    private bool _disposed;

    public Coordinator(
        IHashEngine hashEngine,
        IReferenceVerifier verifier,
        IVirusTotalClient vtClient,
        ICredentialStore credentialStore,
        IClock clock)
    {
        _hashEngine = hashEngine;
        _verifier = verifier;
        _vtClient = vtClient;
        _credentialStore = credentialStore;
        _clock = clock;
    }

    public event Action? StateChanged;

    public Guid? SelectedItemId { get; private set; }

    public IReadOnlyList<FileQueueItem> GetItemsSnapshot()
    {
        lock (_gate)
        {
            return _items.ToList();
        }
    }

    public FileQueueItem? GetSelectedItem()
    {
        lock (_gate)
        {
            return SelectedItemId is { } id
                ? _items.FirstOrDefault(x => x.Id == id)
                : null;
        }
    }

    public void SelectItem(Guid? itemId)
    {
        lock (_gate)
        {
            SelectedItemId = itemId;
        }
        StateChanged?.Invoke();
    }

    public IReadOnlyList<IntakeRejection> EnqueueFiles(IEnumerable<string> rawPaths, bool selectFirstNew)
    {
        var rejections = new List<IntakeRejection>();
        Guid? firstNewOrExisting = null;

        lock (_gate)
        {
            foreach (string raw in rawPaths)
            {
                if (string.IsNullOrWhiteSpace(raw))
                {
                    continue;
                }

                string trimmed = raw.Trim().Trim('"');
                if (trimmed.StartsWith(@"\\.\", StringComparison.Ordinal) ||
                    trimmed.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                    Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) && !uri.IsFile)
                {
                    rejections.Add(new IntakeRejection(raw, "Unsupported path or URL."));
                    continue;
                }

                string normalized;
                try
                {
                    normalized = Path.GetFullPath(trimmed);
                }
                catch (Exception ex)
                {
                    rejections.Add(new IntakeRejection(raw, $"Invalid path: {ex.Message}"));
                    continue;
                }

                if (Directory.Exists(normalized))
                {
                    rejections.Add(new IntakeRejection(raw, "Folders are not supported."));
                    continue;
                }

                var existing = _items.FirstOrDefault(x =>
                    string.Equals(x.NormalizedPath, normalized, StringComparison.OrdinalIgnoreCase));
                if (existing is not null)
                {
                    firstNewOrExisting ??= existing.Id;
                    continue;
                }

                var item = new FileQueueItem(
                    Guid.NewGuid(),
                    1,
                    normalized,
                    Path.GetFileName(normalized),
                    FileReadState.Queued,
                    0,
                    0,
                    null,
                    string.Empty,
                    Array.Empty<ReferenceToken>(),
                    Array.Empty<ParseError>(),
                    _verifier.Compare(null, Array.Empty<ReferenceToken>(), Array.Empty<ParseError>()),
                    CreateInitialVtResult(),
                    _clock.UtcNow);

                _items.Add(item);
                _hashQueue.Enqueue((item.Id, item.Generation));
                firstNewOrExisting ??= item.Id;
            }

            if (selectFirstNew && firstNewOrExisting.HasValue)
            {
                SelectedItemId = firstNewOrExisting;
            }
        }

        StateChanged?.Invoke();
        StartNextHashIfIdle();
        return rejections;
    }

    public void UpdateDraft(Guid itemId, string draft)
    {
        lock (_gate)
        {
            int idx = FindIndex(itemId);
            if (idx < 0)
            {
                return;
            }

            _items[idx] = _items[idx] with { ReferenceDraft = draft };
        }
    }

    public void ApplyReferences(Guid itemId, string draft)
    {
        lock (_gate)
        {
            int idx = FindIndex(itemId);
            if (idx < 0)
            {
                return;
            }

            var item = _items[idx];
            var parse = _verifier.Parse(draft, item.FileName);
            var integrity = _verifier.Compare(item.HashResult?.Hashes, parse.ValidTokens, parse.Errors);
            _items[idx] = item with
            {
                ReferenceDraft = draft,
                AppliedReferences = parse.ValidTokens,
                ReferenceErrors = parse.Errors,
                Integrity = integrity
            };
        }

        StateChanged?.Invoke();
    }

    public void ClearReferences(Guid itemId)
    {
        lock (_gate)
        {
            int idx = FindIndex(itemId);
            if (idx < 0)
            {
                return;
            }

            var item = _items[idx];
            var integrity = _verifier.Compare(item.HashResult?.Hashes, Array.Empty<ReferenceToken>(), Array.Empty<ParseError>());
            _items[idx] = item with
            {
                ReferenceDraft = string.Empty,
                AppliedReferences = Array.Empty<ReferenceToken>(),
                ReferenceErrors = Array.Empty<ParseError>(),
                Integrity = integrity
            };
        }

        StateChanged?.Invoke();
    }

    public void Rehash(Guid itemId)
    {
        lock (_gate)
        {
            int idx = FindIndex(itemId);
            if (idx < 0)
            {
                return;
            }

            CancelTokensForItemLocked(itemId);
            var item = _items[idx];
            long nextGen = item.Generation + 1;
            _items[idx] = item with
            {
                Generation = nextGen,
                ReadState = FileReadState.Queued,
                BytesRead = 0,
                TotalBytes = 0,
                HashResult = null,
                Integrity = _verifier.Compare(null, item.AppliedReferences, item.ReferenceErrors),
                VtResult = CreateInitialVtResult()
            };
            _hashQueue.Enqueue((itemId, nextGen));
        }

        StateChanged?.Invoke();
        StartNextHashIfIdle();
    }

    public void CancelItem(Guid itemId)
    {
        lock (_gate)
        {
            int idx = FindIndex(itemId);
            if (idx < 0)
            {
                return;
            }

            CancelTokensForItemLocked(itemId);
            var item = _items[idx];
            if (item.ReadState is FileReadState.Queued or FileReadState.Hashing)
            {
                _items[idx] = item with
                {
                    Generation = item.Generation + 1,
                    ReadState = FileReadState.Cancelled,
                    HashResult = null,
                    Integrity = _verifier.Compare(null, item.AppliedReferences, item.ReferenceErrors)
                };
            }
        }

        StateChanged?.Invoke();
    }

    public void RemoveItem(Guid itemId)
    {
        lock (_gate)
        {
            int idx = FindIndex(itemId);
            if (idx < 0)
            {
                return;
            }

            CancelTokensForItemLocked(itemId);
            _items.RemoveAt(idx);
            if (SelectedItemId == itemId)
            {
                SelectedItemId = _items.Count > 0 ? _items[Math.Min(idx, _items.Count - 1)].Id : null;
            }
        }

        StateChanged?.Invoke();
    }

    public void ClearAll()
    {
        lock (_gate)
        {
            foreach (var cts in _hashCts.Values)
            {
                cts.Cancel();
                cts.Dispose();
            }
            _hashCts.Clear();

            foreach (var cts in _vtCts.Values)
            {
                cts.Cancel();
                cts.Dispose();
            }
            _vtCts.Clear();

            _hashQueue.Clear();
            _items.Clear();
            SelectedItemId = null;
        }

        StateChanged?.Invoke();
    }

    public void OnCredentialChanged()
    {
        _vtClient.InvalidateCacheAndCancelPending();
        lock (_gate)
        {
            foreach (var cts in _vtCts.Values)
            {
                cts.Cancel();
                cts.Dispose();
            }
            _vtCts.Clear();

            for (int i = 0; i < _items.Count; i++)
            {
                _items[i] = _items[i] with
                {
                    Generation = _items[i].Generation + 1,
                    VtResult = CreateInitialVtResult()
                };
            }
        }

        StateChanged?.Invoke();
    }

    public async Task CheckVirusTotalAsync(Guid itemId, bool forceRefresh)
    {
        string? sha256;
        long gen;
        CancellationTokenSource cts;

        lock (_gate)
        {
            int idx = FindIndex(itemId);
            if (idx < 0)
            {
                return;
            }

            var item = _items[idx];
            if (item.ReadState != FileReadState.Done || item.HashResult?.Hashes is null)
            {
                return;
            }

            if (string.IsNullOrWhiteSpace(_credentialStore.GetKey()))
            {
                _items[idx] = item with { VtResult = CreateInitialVtResult() };
                StateChanged?.Invoke();
                return;
            }

            if (_vtCts.TryGetValue(itemId, out var oldCts))
            {
                oldCts.Cancel();
                oldCts.Dispose();
            }

            cts = new CancellationTokenSource();
            _vtCts[itemId] = cts;
            sha256 = item.HashResult.Hashes.Sha256;
            gen = item.Generation + 1;
            _items[idx] = item with
            {
                Generation = gen,
                VtResult = new VtResult(VtStatus.Queued, null, null, false, null, null, "Queued for VirusTotal lookup.")
            };
        }

        StateChanged?.Invoke();

        var result = await _vtClient.LookupAsync(
            sha256,
            forceRefresh,
            intermediate =>
            {
                lock (_gate)
                {
                    int idx = FindIndex(itemId);
                    if (idx >= 0 && _items[idx].Generation == gen)
                    {
                        _items[idx] = _items[idx] with { VtResult = intermediate };
                    }
                }
                StateChanged?.Invoke();
            },
            cts.Token).ConfigureAwait(false);

        lock (_gate)
        {
            int idx = FindIndex(itemId);
            if (idx >= 0 && _items[idx].Generation == gen)
            {
                _items[idx] = _items[idx] with { VtResult = result };
            }
        }

        StateChanged?.Invoke();
    }

    private void StartNextHashIfIdle()
    {
        (Guid Id, long Generation, string Path) next = (Guid.Empty, 0, string.Empty);
        CancellationTokenSource? cts = null;

        lock (_gate)
        {
            if (_isHashingRunning)
            {
                return;
            }

            while (_hashQueue.Count > 0)
            {
                var candidate = _hashQueue.Dequeue();
                int idx = FindIndex(candidate.Id);
                if (idx >= 0 && _items[idx].Generation == candidate.Generation && _items[idx].ReadState == FileReadState.Queued)
                {
                    cts = new CancellationTokenSource();
                    _hashCts[candidate.Id] = cts;
                    _items[idx] = _items[idx] with { ReadState = FileReadState.Hashing };
                    next = (candidate.Id, candidate.Generation, _items[idx].NormalizedPath);
                    _isHashingRunning = true;
                    break;
                }
            }
        }

        if (cts is null)
        {
            return;
        }

        StateChanged?.Invoke();
        _ = RunHashJobAsync(next.Id, next.Generation, next.Path, cts);
    }

    private async Task RunHashJobAsync(Guid itemId, long generation, string path, CancellationTokenSource cts)
    {
        try
        {
            var progress = new Progress<HashProgress>(p =>
            {
                lock (_gate)
                {
                    int idx = FindIndex(itemId);
                    if (idx >= 0 && _items[idx].Generation == generation)
                    {
                        _items[idx] = _items[idx] with { BytesRead = p.BytesRead, TotalBytes = p.TotalBytes };
                    }
                }
                StateChanged?.Invoke();
            });

            var result = await _hashEngine.ComputeAsync(path, progress, cts.Token).ConfigureAwait(false);

            lock (_gate)
            {
                int idx = FindIndex(itemId);
                if (idx >= 0 && _items[idx].Generation == generation)
                {
                    var item = _items[idx];
                    var integrity = _verifier.Compare(result.Hashes, item.AppliedReferences, item.ReferenceErrors);
                    _items[idx] = item with
                    {
                        ReadState = result.IsSuccess ? FileReadState.Done : FileReadState.Error,
                        HashResult = result,
                        BytesRead = result.FileSizeBytes,
                        TotalBytes = result.FileSizeBytes,
                        Integrity = integrity
                    };
                }
            }
        }
        catch (OperationCanceledException)
        {
            lock (_gate)
            {
                int idx = FindIndex(itemId);
                if (idx >= 0 && _items[idx].Generation == generation)
                {
                    var item = _items[idx];
                    _items[idx] = item with
                    {
                        ReadState = FileReadState.Cancelled,
                        HashResult = null,
                        Integrity = _verifier.Compare(null, item.AppliedReferences, item.ReferenceErrors)
                    };
                }
            }
        }
        finally
        {
            lock (_gate)
            {
                if (_hashCts.TryGetValue(itemId, out var stored) && ReferenceEquals(stored, cts))
                {
                    _hashCts.Remove(itemId);
                }
                cts.Dispose();
                _isHashingRunning = false;
            }

            StateChanged?.Invoke();
            StartNextHashIfIdle();
        }
    }

    private VtResult CreateInitialVtResult()
    {
        bool hasKey = !string.IsNullOrWhiteSpace(_credentialStore.GetKey());
        return hasKey
            ? new VtResult(VtStatus.NotChecked, null, null, false, null, null, "Not checked.")
            : new VtResult(VtStatus.NotConfigured, null, null, false, null, null, "Not configured.");
    }

    private int FindIndex(Guid itemId) => _items.FindIndex(x => x.Id == itemId);

    private void CancelTokensForItemLocked(Guid itemId)
    {
        if (_hashCts.TryGetValue(itemId, out var hCts))
        {
            hCts.Cancel();
            hCts.Dispose();
            _hashCts.Remove(itemId);
        }

        if (_vtCts.TryGetValue(itemId, out var vCts))
        {
            vCts.Cancel();
            vCts.Dispose();
            _vtCts.Remove(itemId);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        ClearAll();
    }
}
