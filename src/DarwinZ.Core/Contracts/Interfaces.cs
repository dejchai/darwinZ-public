namespace DarwinZ.Core.Contracts;

public interface IHashEngine
{
    Task<HashResult> ComputeAsync(string path, IProgress<HashProgress>? progress, CancellationToken ct);
}

public interface IReferenceVerifier
{
    ParseResult Parse(string text, string selectedFileName);
    IntegrityResult Compare(
        HashSetValues? hashes,
        IReadOnlyList<ReferenceToken> references,
        IReadOnlyList<ParseError> parseErrors);
}

public interface IVirusTotalClient
{
    Task<VtResult> LookupAsync(
        string sha256,
        bool forceRefresh,
        Action<VtResult>? onStateChanged,
        CancellationToken ct);

    void InvalidateCacheAndCancelPending();
}

public interface ICredentialStore
{
    string? GetKey();
    bool IsRemembered { get; }
    void SaveKey(string key, bool rememberOnThisPc, out string? storageWarning);
    void ForgetKey();
}

public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public interface IReportComposer
{
    FileReport Compose(FileQueueItem item, bool includeLocalPath);
    string FormatPlainText(FileReport report);
}
