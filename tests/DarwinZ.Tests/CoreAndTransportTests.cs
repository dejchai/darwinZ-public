using System.Net;
using System.Text;
using DarwinZ.Core.Contracts;
using DarwinZ.Core.Coordination;
using DarwinZ.Core.Hashing;
using DarwinZ.Core.Reporting;
using DarwinZ.Core.Verification;
using DarwinZ.Windows.Security;
using DarwinZ.Windows.VirusTotal;
using Xunit;

namespace DarwinZ.Tests;

internal sealed class FakeClock : IClock
{
    public DateTimeOffset UtcNow { get; set; } = new(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);
}

internal sealed class FakeCredentialStore : ICredentialStore
{
    public string? Key { get; set; }
    public bool IsRemembered => false;
    public string? GetKey() => Key;
    public void SaveKey(string key, bool rememberOnThisPc, out string? storageWarning)
    {
        Key = key;
        storageWarning = null;
    }
    public void ForgetKey() => Key = null;
}

internal sealed class FakeHttpHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;
    public List<HttpRequestMessage> Requests { get; } = new();

    public FakeHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> handler)
    {
        _handler = handler;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Add(request);
        return Task.FromResult(_handler(request));
    }
}

public sealed class CoreAndTransportTests
{
    [Fact]
    public async Task HashEngine_ComputesKnownVectors_AndDetectsMissingFile()
    {
        var clock = new FakeClock();
        var engine = new HashEngine(clock);
        string tempFile = Path.Combine(Path.GetTempPath(), $"darwinz-abc-{Guid.NewGuid():N}.txt");
        try
        {
            await File.WriteAllBytesAsync(tempFile, Encoding.ASCII.GetBytes("abc"));
            var res = await engine.ComputeAsync(tempFile, null, CancellationToken.None);

            Assert.True(res.IsSuccess);
            Assert.Equal(3, res.FileSizeBytes);
            Assert.Equal("900150983cd24fb0d6963f7d28e17f72", res.Hashes!.Md5);
            Assert.Equal("a9993e364706816aba3e25717850c26c9cd0d89d", res.Hashes.Sha1);
            Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", res.Hashes.Sha256);

            var emptyFile = Path.Combine(Path.GetTempPath(), $"darwinz-empty-{Guid.NewGuid():N}.bin");
            await File.WriteAllBytesAsync(emptyFile, Array.Empty<byte>());
            try
            {
                var emptyRes = await engine.ComputeAsync(emptyFile, null, CancellationToken.None);
                Assert.True(emptyRes.IsSuccess);
                Assert.Equal(0, emptyRes.FileSizeBytes);
                Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", emptyRes.Hashes!.Sha256);
            }
            finally
            {
                File.Delete(emptyFile);
            }

            var missing = await engine.ComputeAsync(tempFile + ".missing", null, CancellationToken.None);
            Assert.False(missing.IsSuccess);
            Assert.Null(missing.Hashes);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void ReferenceVerifier_ParsesFormats_AndRejectsInvalidOrMismatchedFilenames()
    {
        var verifier = new ReferenceVerifier();
        string sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        string md5 = "900150983cd24fb0d6963f7d28e17f72";

        string input = $"""
            SHA-256: {sha256.ToUpperInvariant()}
            {md5} *sample.bin
            SHA256 (sample.bin) = {sha256}
            """;

        var parsed = verifier.Parse(input, "SAMPLE.BIN");
        Assert.False(parsed.InputTooLarge);
        Assert.Empty(parsed.Errors);
        Assert.Equal(2, parsed.ValidTokens.Count);

        var bad = verifier.Parse($"{md5} ../other.bin\nhttps://example.com/{sha256}\nMD5: {sha256}", "sample.bin");
        Assert.Equal(3, bad.Errors.Count);
        Assert.Empty(bad.ValidTokens);
    }

    [Fact]
    public void ReferenceVerifier_Compare_DetectsConflictAndMismatchAndMatch()
    {
        var verifier = new ReferenceVerifier();
        var hashes = new HashSetValues(
            "900150983cd24fb0d6963f7d28e17f72",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        var conflictRefs = new[]
        {
            new ReferenceToken(HashAlgorithmKind.Sha256, hashes.Sha256, null),
            new ReferenceToken(HashAlgorithmKind.Sha256, new string('0', 64), null)
        };
        var conflict = verifier.Compare(hashes, conflictRefs, Array.Empty<ParseError>());
        Assert.Equal(ReferenceMatchStatus.Conflict, conflict.AggregateStatus);
        Assert.Equal(ReferenceMatchStatus.Conflict, conflict.ByAlgorithm[HashAlgorithmKind.Sha256].Status);

        var match = verifier.Compare(hashes, new[] { new ReferenceToken(HashAlgorithmKind.Md5, hashes.Md5, null) }, Array.Empty<ParseError>());
        Assert.Equal(ReferenceMatchStatus.Match, match.AggregateStatus);

        var unavail = verifier.Compare(null, Array.Empty<ReferenceToken>(), Array.Empty<ParseError>());
        Assert.Equal(ReferenceMatchStatus.Unavailable, unavail.AggregateStatus);
    }

    [Fact]
    public async Task VirusTotalClient_ValidatesSchema_CachesAndMapsErrors()
    {
        var clock = new FakeClock();
        var creds = new FakeCredentialStore { Key = "test-key-123" };
        string sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        string json = $$"""
        {
          "data": {
            "type": "file",
            "id": "{{sha256}}",
            "attributes": {
              "sha256": "{{sha256}}",
              "reputation": -5,
              "last_analysis_date": 1700000000,
              "last_analysis_stats": {
                "malicious": 2,
                "suspicious": 1,
                "harmless": 50,
                "undetected": 10,
                "type-unsupported": 3
              },
              "last_analysis_results": {
                "EngineB": { "category": "undetected", "result": null },
                "EngineA": { "category": "malicious", "result": "Trojan.Test" }
              }
            }
          }
        }
        """;

        var handler = new FakeHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        });
        using var http = new HttpClient(handler);
        var client = new VirusTotalClient(http, creds, clock);

        var res1 = await client.LookupAsync(sha256, false, null, CancellationToken.None);
        Assert.Equal(VtStatus.Available, res1.Status);
        Assert.False(res1.IsCached);
        Assert.Equal(2, res1.Data!.MaliciousCount);
        Assert.Equal(66, res1.Data.TotalOutcomes);
        Assert.Equal(-5, res1.Data.Reputation);
        Assert.Single(handler.Requests);
        Assert.Equal($"https://www.virustotal.com/api/v3/files/{sha256}", handler.Requests[0].RequestUri!.ToString());
        Assert.Equal("test-key-123", handler.Requests[0].Headers.GetValues("x-apikey").Single());

        var res2 = await client.LookupAsync(sha256, false, null, CancellationToken.None);
        Assert.True(res2.IsCached);
        Assert.Single(handler.Requests);

        creds.ForgetKey();
        client.InvalidateCacheAndCancelPending();
        var noKey = await client.LookupAsync(sha256, false, null, CancellationToken.None);
        Assert.Equal(VtStatus.NotConfigured, noKey.Status);
    }

    [Fact]
    public void DpapiCredentialStore_SavesAndForgetsWithoutLeaking()
    {
        string blob = Path.Combine(Path.GetTempPath(), $"darwinz-dpapi-{Guid.NewGuid():N}.bin");
        try
        {
            var store = new DpapiCredentialStore(blob);
            store.SaveKey("secret-api-key", rememberOnThisPc: true, out string? warning);
            Assert.Null(warning);
            Assert.True(store.IsRemembered);
            Assert.True(File.Exists(blob));

            byte[] raw = File.ReadAllBytes(blob);
            Assert.DoesNotContain("secret-api-key", Encoding.UTF8.GetString(raw));

            var reloaded = new DpapiCredentialStore(blob);
            Assert.Equal("secret-api-key", reloaded.GetKey());

            reloaded.ForgetKey();
            Assert.Null(reloaded.GetKey());
            Assert.False(File.Exists(blob));
        }
        finally
        {
            if (File.Exists(blob)) File.Delete(blob);
        }
    }

    [Fact]
    public void ReportComposer_IncludesNotices_AndOmitsPathByDefault()
    {
        var composer = new ReportComposer();
        var verifier = new ReferenceVerifier();
        var hashes = new HashSetValues(new string('a', 32), new string('b', 40), new string('c', 64));
        var item = new FileQueueItem(
            Guid.NewGuid(),
            1,
            @"C:\secret\folder\test.bin",
            "test.bin",
            FileReadState.Done,
            10,
            10,
            new HashResult(true, hashes, 10, DateTimeOffset.UtcNow, null),
            string.Empty,
            Array.Empty<ReferenceToken>(),
            Array.Empty<ParseError>(),
            verifier.Compare(hashes, Array.Empty<ReferenceToken>(), Array.Empty<ParseError>()),
            new VtResult(VtStatus.NotConfigured, null, null, false, null, null, "Not configured."),
            DateTimeOffset.UtcNow);

        var report = composer.Compose(item, includeLocalPath: false);
        string text = composer.FormatPlainText(report);

        Assert.DoesNotContain(@"C:\secret\folder", text);
        Assert.Contains(ReportComposer.IntegrityNotice, text);
        Assert.Contains(ReportComposer.VtNotice, text);
    }
}
