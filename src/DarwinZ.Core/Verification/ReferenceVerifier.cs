using System.Text;
using System.Text.RegularExpressions;
using DarwinZ.Core.Contracts;

namespace DarwinZ.Core.Verification;

public sealed partial class ReferenceVerifier : IReferenceVerifier
{
    public const int MaxInputBytes = 64 * 1024;
    public const int MaxTokens = 1000;

    private static readonly Regex BsdLineRegex = CreateBsdRegex();
    private static readonly Regex GnuLineRegex = CreateGnuRegex();
    private static readonly Regex LabeledLineRegex = CreateLabeledRegex();

    [GeneratedRegex(@"^\s*(?<algo>MD5|SHA-?1|SHA-?256)\s*\((?<file>.+?)\)\s*=\s*(?<hex>[0-9a-fA-F]+)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CreateBsdRegex();

    [GeneratedRegex(@"^\s*(?<hex>[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\s+\*?(?<file>.+?)\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex CreateGnuRegex();

    [GeneratedRegex(@"^\s*(?<algo>MD5|SHA-?1|SHA-?256)\s*(?::|=|\s)\s*(?<hex>[0-9a-fA-F]+)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CreateLabeledRegex();

    public ParseResult Parse(string text, string selectedFileName)
    {
        if (string.IsNullOrEmpty(text))
        {
            return new ParseResult(Array.Empty<ReferenceToken>(), Array.Empty<ParseError>(), false);
        }

        if (Encoding.UTF8.GetByteCount(text) > MaxInputBytes)
        {
            return new ParseResult(
                Array.Empty<ReferenceToken>(),
                new[] { new ParseError(0, string.Empty, "Input exceeds 64 KiB limit.") },
                true);
        }

        var tokens = new List<ReferenceToken>();
        var seen = new HashSet<(HashAlgorithmKind, string)>();
        var errors = new List<ParseError>();

        string[] lines = text.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            int lineNumber = i + 1;
            string rawLine = lines[i];
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            if (tokens.Count >= MaxTokens)
            {
                return new ParseResult(
                    Array.Empty<ReferenceToken>(),
                    new[] { new ParseError(lineNumber, line, $"Input exceeds {MaxTokens} reference tokens limit.") },
                    true);
            }

            if (TryParseBsd(line, selectedFileName, lineNumber, out var bsdToken, out var bsdError))
            {
                if (bsdError is not null)
                {
                    errors.Add(bsdError);
                }
                else if (bsdToken is not null && seen.Add((bsdToken.Algorithm, bsdToken.NormalizedHex)))
                {
                    tokens.Add(bsdToken);
                }
                continue;
            }

            if (TryParseGnu(line, selectedFileName, lineNumber, out var gnuToken, out var gnuError))
            {
                if (gnuError is not null)
                {
                    errors.Add(gnuError);
                }
                else if (gnuToken is not null && seen.Add((gnuToken.Algorithm, gnuToken.NormalizedHex)))
                {
                    tokens.Add(gnuToken);
                }
                continue;
            }

            if (TryParseLabeled(line, lineNumber, out var labeledToken, out var labeledError))
            {
                if (labeledError is not null)
                {
                    errors.Add(labeledError);
                }
                else if (labeledToken is not null && seen.Add((labeledToken.Algorithm, labeledToken.NormalizedHex)))
                {
                    tokens.Add(labeledToken);
                }
                continue;
            }

            string[] parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            foreach (string part in parts)
            {
                if (tokens.Count >= MaxTokens)
                {
                    return new ParseResult(
                        Array.Empty<ReferenceToken>(),
                        new[] { new ParseError(lineNumber, line, $"Input exceeds {MaxTokens} reference tokens limit.") },
                        true);
                }

                if (TryClassifyHex(part, out var algo))
                {
                    string normalized = part.ToLowerInvariant();
                    if (seen.Add((algo, normalized)))
                    {
                        tokens.Add(new ReferenceToken(algo, normalized, null));
                    }
                }
                else
                {
                    errors.Add(new ParseError(lineNumber, part, "Invalid or unsupported hash token."));
                }
            }
        }

        return new ParseResult(tokens, errors, false);
    }

    public IntegrityResult Compare(
        HashSetValues? hashes,
        IReadOnlyList<ReferenceToken> references,
        IReadOnlyList<ParseError> parseErrors)
    {
        var byAlgo = new Dictionary<HashAlgorithmKind, AlgorithmComparison>();

        if (hashes is null)
        {
            foreach (HashAlgorithmKind algo in Enum.GetValues<HashAlgorithmKind>())
            {
                byAlgo[algo] = new AlgorithmComparison(algo, null, Array.Empty<PerValueMatch>(), ReferenceMatchStatus.Unavailable);
            }

            return new IntegrityResult(ReferenceMatchStatus.Unavailable, byAlgo, "Local hashes unavailable.");
        }

        if (parseErrors.Count > 0)
        {
            foreach (HashAlgorithmKind algo in Enum.GetValues<HashAlgorithmKind>())
            {
                string computed = GetComputedHash(hashes, algo);
                byAlgo[algo] = new AlgorithmComparison(algo, computed, Array.Empty<PerValueMatch>(), ReferenceMatchStatus.InvalidReference);
            }

            return new IntegrityResult(ReferenceMatchStatus.InvalidReference, byAlgo, "Invalid reference input.");
        }

        bool anyConflict = false;
        bool anyMismatch = false;
        bool anyMatch = false;

        foreach (HashAlgorithmKind algo in Enum.GetValues<HashAlgorithmKind>())
        {
            string computed = GetComputedHash(hashes, algo);
            var distinctRefs = references
                .Where(r => r.Algorithm == algo)
                .Select(r => r.NormalizedHex)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(hex => new PerValueMatch(hex, string.Equals(hex, computed, StringComparison.OrdinalIgnoreCase)))
                .ToList();

            ReferenceMatchStatus status;
            if (distinctRefs.Count == 0)
            {
                status = ReferenceMatchStatus.NotProvided;
            }
            else if (distinctRefs.Count > 1)
            {
                status = ReferenceMatchStatus.Conflict;
                anyConflict = true;
            }
            else if (distinctRefs[0].IsMatch)
            {
                status = ReferenceMatchStatus.Match;
                anyMatch = true;
            }
            else
            {
                status = ReferenceMatchStatus.Mismatch;
                anyMismatch = true;
            }

            byAlgo[algo] = new AlgorithmComparison(algo, computed, distinctRefs, status);
        }

        ReferenceMatchStatus aggregate =
            anyConflict ? ReferenceMatchStatus.Conflict :
            anyMismatch ? ReferenceMatchStatus.Mismatch :
            anyMatch ? ReferenceMatchStatus.Match :
            ReferenceMatchStatus.NotProvided;

        string summary = aggregate switch
        {
            ReferenceMatchStatus.Conflict => "Conflict: multiple distinct references entered for the same algorithm.",
            ReferenceMatchStatus.Mismatch => "Mismatch: one or more reference hashes do not match.",
            ReferenceMatchStatus.Match => "Match: all supplied reference hashes match.",
            _ => "Not provided: no reference hashes supplied."
        };

        return new IntegrityResult(aggregate, byAlgo, summary);
    }

    private static string GetComputedHash(HashSetValues hashes, HashAlgorithmKind algo) => algo switch
    {
        HashAlgorithmKind.Md5 => hashes.Md5,
        HashAlgorithmKind.Sha1 => hashes.Sha1,
        HashAlgorithmKind.Sha256 => hashes.Sha256,
        _ => string.Empty
    };

    private static bool TryParseBsd(
        string line,
        string selectedFileName,
        int lineNumber,
        out ReferenceToken? token,
        out ParseError? error)
    {
        var match = BsdLineRegex.Match(line);
        if (!match.Success)
        {
            token = null;
            error = null;
            return false;
        }

        string algoText = match.Groups["algo"].Value;
        string fileText = match.Groups["file"].Value.Trim();
        string hexText = match.Groups["hex"].Value;

        if (!TryParseAlgorithmLabel(algoText, out var labeledAlgo) || !TryClassifyHex(hexText, out var hexAlgo))
        {
            token = null;
            error = new ParseError(lineNumber, line, "Invalid hash length in BSD checksum line.");
            return true;
        }

        if (labeledAlgo != hexAlgo)
        {
            token = null;
            error = new ParseError(lineNumber, line, $"Algorithm label {algoText} does not match hash length.");
            return true;
        }

        if (!IsValidChecksumFilename(fileText, selectedFileName, out string? fileError))
        {
            token = null;
            error = new ParseError(lineNumber, line, fileError!);
            return true;
        }

        token = new ReferenceToken(hexAlgo, hexText.ToLowerInvariant(), fileText);
        error = null;
        return true;
    }

    private static bool TryParseGnu(
        string line,
        string selectedFileName,
        int lineNumber,
        out ReferenceToken? token,
        out ParseError? error)
    {
        var match = GnuLineRegex.Match(line);
        if (!match.Success)
        {
            token = null;
            error = null;
            return false;
        }

        string hexText = match.Groups["hex"].Value;
        string fileText = match.Groups["file"].Value.Trim();

        if (TryClassifyHex(fileText, out _))
        {
            token = null;
            error = null;
            return false;
        }

        if (!TryClassifyHex(hexText, out var hexAlgo))
        {
            token = null;
            error = new ParseError(lineNumber, line, "Invalid hash length in checksum line.");
            return true;
        }

        if (!IsValidChecksumFilename(fileText, selectedFileName, out string? fileError))
        {
            token = null;
            error = new ParseError(lineNumber, line, fileError!);
            return true;
        }

        token = new ReferenceToken(hexAlgo, hexText.ToLowerInvariant(), fileText);
        error = null;
        return true;
    }

    private static bool TryParseLabeled(
        string line,
        int lineNumber,
        out ReferenceToken? token,
        out ParseError? error)
    {
        var match = LabeledLineRegex.Match(line);
        if (!match.Success)
        {
            token = null;
            error = null;
            return false;
        }

        string algoText = match.Groups["algo"].Value;
        string hexText = match.Groups["hex"].Value;

        if (!TryParseAlgorithmLabel(algoText, out var labeledAlgo) || !TryClassifyHex(hexText, out var hexAlgo))
        {
            token = null;
            error = new ParseError(lineNumber, line, $"Invalid hash length for {algoText}.");
            return true;
        }

        if (labeledAlgo != hexAlgo)
        {
            token = null;
            error = new ParseError(lineNumber, line, $"Algorithm label {algoText} does not match hash length.");
            return true;
        }

        token = new ReferenceToken(hexAlgo, hexText.ToLowerInvariant(), null);
        error = null;
        return true;
    }

    private static bool IsValidChecksumFilename(string checksumFile, string selectedFileName, out string? reason)
    {
        if (checksumFile.Contains("..") ||
            checksumFile.Contains('/') ||
            checksumFile.Contains('\\') ||
            checksumFile.Contains(':'))
        {
            reason = "Checksum filename contains disallowed path characters.";
            return false;
        }

        if (!string.Equals(checksumFile, selectedFileName, StringComparison.OrdinalIgnoreCase))
        {
            reason = $"Checksum filename '{checksumFile}' does not match selected file '{selectedFileName}'.";
            return false;
        }

        reason = null;
        return true;
    }

    private static bool TryParseAlgorithmLabel(string label, out HashAlgorithmKind algo)
    {
        switch (label.ToUpperInvariant())
        {
            case "MD5":
                algo = HashAlgorithmKind.Md5;
                return true;
            case "SHA1":
            case "SHA-1":
                algo = HashAlgorithmKind.Sha1;
                return true;
            case "SHA256":
            case "SHA-256":
                algo = HashAlgorithmKind.Sha256;
                return true;
            default:
                algo = default;
                return false;
        }
    }

    private static bool TryClassifyHex(string token, out HashAlgorithmKind algo)
    {
        algo = default;
        if (token.Length is not (32 or 40 or 64))
        {
            return false;
        }

        foreach (char c in token)
        {
            if (!Uri.IsHexDigit(c))
            {
                return false;
            }
        }

        algo = token.Length switch
        {
            32 => HashAlgorithmKind.Md5,
            40 => HashAlgorithmKind.Sha1,
            64 => HashAlgorithmKind.Sha256,
            _ => default
        };
        return true;
    }
}
