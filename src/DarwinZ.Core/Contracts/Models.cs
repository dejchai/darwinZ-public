namespace DarwinZ.Core.Contracts;

public enum HashAlgorithmKind
{
    Md5,
    Sha1,
    Sha256
}

public sealed record HashSetValues(string Md5, string Sha1, string Sha256);

public enum FileReadState
{
    Queued,
    Hashing,
    Done,
    Cancelled,
    Error
}

public sealed record HashProgress(long BytesRead, long TotalBytes);

public sealed record HashResult(
    bool IsSuccess,
    HashSetValues? Hashes,
    long FileSizeBytes,
    DateTimeOffset CompletedAtUtc,
    string? ErrorMessage);

public sealed record ReferenceToken(
    HashAlgorithmKind Algorithm,
    string NormalizedHex,
    string? Filename);

public sealed record ParseError(
    int LineNumber,
    string LineText,
    string Reason);

public sealed record ParseResult(
    IReadOnlyList<ReferenceToken> ValidTokens,
    IReadOnlyList<ParseError> Errors,
    bool InputTooLarge);

public enum ReferenceMatchStatus
{
    NotProvided,
    Match,
    Mismatch,
    Conflict,
    Unavailable,
    InvalidReference
}

public sealed record PerValueMatch(string NormalizedHex, bool IsMatch);

public sealed record AlgorithmComparison(
    HashAlgorithmKind Algorithm,
    string? ComputedHex,
    IReadOnlyList<PerValueMatch> References,
    ReferenceMatchStatus Status);

public sealed record IntegrityResult(
    ReferenceMatchStatus AggregateStatus,
    IReadOnlyDictionary<HashAlgorithmKind, AlgorithmComparison> ByAlgorithm,
    string SummaryText);

public enum VtStatus
{
    NotConfigured,
    NotChecked,
    Queued,
    RateLimitWait,
    Fetching,
    Available,
    PartialReport,
    NoReportFound,
    RequestRejected,
    AuthFailed,
    Forbidden,
    RateLimited,
    ServiceUnavailable,
    NetworkError,
    Timeout,
    InvalidResponse,
    Cancelled,
    Error
}

public sealed record VtEngineResult(
    string EngineName,
    string Category,
    string? Result,
    string? EngineVersion,
    string? EngineUpdate);

public sealed record VtReportData(
    string Sha256,
    IReadOnlyDictionary<string, int> Stats,
    int? TotalOutcomes,
    int? MaliciousCount,
    int? SuspiciousCount,
    int? Reputation,
    int? HarmlessVotes,
    int? MaliciousVotes,
    DateTimeOffset? LastAnalysisDateUtc,
    long? VtSize,
    string? VtMeaningfulName,
    IReadOnlyList<VtEngineResult> EngineResults);

public sealed record VtResult(
    VtStatus Status,
    VtReportData? Data,
    DateTimeOffset? RetrievedAtUtc,
    bool IsCached,
    int? HttpStatusCode,
    string? ErrorCode,
    string Message,
    DateTimeOffset? RetryAfterUtc = null);

public sealed record FileQueueItem(
    Guid Id,
    long Generation,
    string NormalizedPath,
    string FileName,
    FileReadState ReadState,
    long BytesRead,
    long TotalBytes,
    HashResult? HashResult,
    string ReferenceDraft,
    IReadOnlyList<ReferenceToken> AppliedReferences,
    IReadOnlyList<ParseError> ReferenceErrors,
    IntegrityResult Integrity,
    VtResult VtResult,
    DateTimeOffset AddedAtUtc);

public sealed record FileReport(
    string FileName,
    long? FileSizeBytes,
    DateTimeOffset? HashedAtUtc,
    HashSetValues? Hashes,
    IntegrityResult Integrity,
    VtResult VtResult,
    string? OptionalLocalPath);
