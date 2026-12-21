using System.Text;
using DarwinZ.Core.Contracts;

namespace DarwinZ.Core.Reporting;

public sealed class ReportComposer : IReportComposer
{
    public const string IntegrityNotice =
        "Matching hashes only show agreement with the supplied reference, even across multiple algorithms. They do not establish that the download source or the file is safe.";

    public const string LegacyFingerprintNotice =
        "MD5 and SHA-1 are legacy fingerprints; prefer SHA-256 when a trusted source provides it.";

    public const string VtNotice =
        "VirusTotal reports are historical observations, not a guarantee of safety; no detections does not prove a file is safe.";

    public FileReport Compose(FileQueueItem item, bool includeLocalPath)
    {
        return new FileReport(
            item.FileName,
            item.HashResult?.IsSuccess == true ? item.HashResult.FileSizeBytes : null,
            item.HashResult?.IsSuccess == true ? item.HashResult.CompletedAtUtc : null,
            item.HashResult?.Hashes,
            item.Integrity,
            item.VtResult,
            includeLocalPath ? item.NormalizedPath : null);
    }

    public string FormatPlainText(FileReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"File: {report.FileName}");
        if (!string.IsNullOrWhiteSpace(report.OptionalLocalPath))
        {
            sb.AppendLine($"Path: {report.OptionalLocalPath}");
        }

        sb.AppendLine($"Size: {(report.FileSizeBytes.HasValue ? $"{report.FileSizeBytes.Value} bytes" : "N/A")}");
        sb.AppendLine($"Hashed (UTC): {(report.HashedAtUtc.HasValue ? report.HashedAtUtc.Value.ToString("O") : "N/A")}");
        sb.AppendLine();

        sb.AppendLine("Computed Hashes:");
        sb.AppendLine($"  MD5:     {report.Hashes?.Md5 ?? "N/A"}");
        sb.AppendLine($"  SHA-1:   {report.Hashes?.Sha1 ?? "N/A"}");
        sb.AppendLine($"  SHA-256: {report.Hashes?.Sha256 ?? "N/A"}");
        sb.AppendLine();

        sb.AppendLine($"Integrity Status: {report.Integrity.AggregateStatus} - {report.Integrity.SummaryText}");
        foreach (HashAlgorithmKind algo in Enum.GetValues<HashAlgorithmKind>())
        {
            if (report.Integrity.ByAlgorithm.TryGetValue(algo, out var comp))
            {
                sb.AppendLine($"  {algo}: {comp.Status}");
                foreach (var r in comp.References)
                {
                    sb.AppendLine($"    - {r.NormalizedHex} ({(r.IsMatch ? "Match" : "Mismatch")})");
                }
            }
        }

        sb.AppendLine($"Notice: {IntegrityNotice}");
        sb.AppendLine($"Notice: {LegacyFingerprintNotice}");
        sb.AppendLine();

        sb.AppendLine($"VirusTotal Status: {report.VtResult.Status} - {report.VtResult.Message}");
        if (report.VtResult.RetrievedAtUtc.HasValue)
        {
            sb.AppendLine($"Retrieved (UTC): {report.VtResult.RetrievedAtUtc.Value:O}{(report.VtResult.IsCached ? " (Cached)" : string.Empty)}");
        }

        if (report.VtResult.Data is { } vt)
        {
            string mal = vt.MaliciousCount.HasValue && vt.TotalOutcomes.HasValue
                ? $"{vt.MaliciousCount.Value} / {vt.TotalOutcomes.Value}"
                : "N/A";
            sb.AppendLine($"Malicious: {mal}");
            sb.AppendLine($"Suspicious: {(vt.SuspiciousCount.HasValue ? vt.SuspiciousCount.Value.ToString() : "N/A")}");
            sb.AppendLine($"Community Reputation: {(vt.Reputation.HasValue ? vt.Reputation.Value.ToString() : "N/A")}");
            sb.AppendLine($"Last Analysis (UTC): {(vt.LastAnalysisDateUtc.HasValue ? vt.LastAnalysisDateUtc.Value.ToString("O") : "N/A")}");
        }

        sb.AppendLine($"Notice: {VtNotice}");
        return sb.ToString();
    }
}
