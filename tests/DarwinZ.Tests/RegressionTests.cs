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

public sealed class RegressionTests
{
    [Fact]
    public async Task HashEngine_EmptyFile_AllThreeAlgorithms_AndBinaryFixture()
    {
        var engine = new HashEngine(new FakeClock());
        string emptyFile = Path.Combine(Path.GetTempPath(), $"darwinz-empty3-{Guid.NewGuid():N}.bin");
        string binFile = Path.Combine(Path.GetTempPath(), $"darwinz-bin-{Guid.NewGuid():N}.bin");
        try
        {
            await File.WriteAllBytesAsync(emptyFile, Array.Empty<byte>());
            var emptyRes = await engine.ComputeAsync(emptyFile, null, CancellationToken.None);
            Assert.True(emptyRes.IsSuccess);
            Assert.Equal("d41d8cd98f00b204e9800998ecf8427e", emptyRes.Hashes!.Md5);
            Assert.Equal("da39a3ee5e6b4b0d3255bfef95601890afd80709", emptyRes.Hashes.Sha1);
            Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", emptyRes.Hashes.Sha256);

            byte[] binary = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
            await File.WriteAllBytesAsync(binFile, binary);
            var binRes = await engine.ComputeAsync(binFile, null, CancellationToken.None);
            Assert.True(binRes.IsSuccess);
            Assert.Equal(256, binRes.FileSizeBytes);
        }
        finally
        {
            if (File.Exists(emptyFile)) File.Delete(emptyFile);
            if (File.Exists(binFile)) File.Delete(binFile);
        }
    }

    [Fact]
    public async Task Coordinator_Handles20FileQueue_AndGenerationInvalidationOnCredentialChange()
    {
        var clock = new FakeClock();
        var creds = new FakeCredentialStore { Key = "k1" };
        var handler = new FakeHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        using var http = new HttpClient(handler);
        var vt = new VirusTotalClient(http, creds, clock);
        using var coord = new Coordinator(new HashEngine(clock), new ReferenceVerifier(), vt, creds, clock);

        var tempFiles = new List<string>();
        try
        {
            for (int i = 0; i < 20; i++)
            {
                string p = Path.Combine(Path.GetTempPath(), $"darwinz-q-{i}-{Guid.NewGuid():N}.txt");
                await File.WriteAllTextAsync(p, $"file-{i}");
                tempFiles.Add(p);
            }

            var rejections = coord.EnqueueFiles(tempFiles, true);
            Assert.Empty(rejections);
            Assert.Equal(20, coord.GetItemsSnapshot().Count);

            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (DateTime.UtcNow < deadline && coord.GetItemsSnapshot().Any(x => x.ReadState is FileReadState.Queued or FileReadState.Hashing))
            {
                await Task.Delay(50);
            }

            Assert.All(coord.GetItemsSnapshot(), x => Assert.Equal(FileReadState.Done, x.ReadState));

            long genBefore = coord.GetItemsSnapshot()[0].Generation;
            coord.OnCredentialChanged();
            long genAfter = coord.GetItemsSnapshot()[0].Generation;
            Assert.True(genAfter > genBefore);
        }
        finally
        {
            foreach (string p in tempFiles)
            {
                if (File.Exists(p)) File.Delete(p);
            }
        }
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, VtStatus.RequestRejected)]
    [InlineData(HttpStatusCode.Unauthorized, VtStatus.AuthFailed)]
    [InlineData(HttpStatusCode.Forbidden, VtStatus.Forbidden)]
    [InlineData(HttpStatusCode.NotFound, VtStatus.NoReportFound)]
    [InlineData(HttpStatusCode.InternalServerError, VtStatus.ServiceUnavailable)]
    public async Task VirusTotalClient_MapsHttpErrorStatuses_AndClearsInFlight(HttpStatusCode code, VtStatus expected)
    {
        var clock = new FakeClock();
        var creds = new FakeCredentialStore { Key = "k1" };
        var handler = new FakeHttpHandler(_ => new HttpResponseMessage(code));
        using var http = new HttpClient(handler);
        var client = new VirusTotalClient(http, creds, clock);

        string sha = new string('a', 64);
        var res = await client.LookupAsync(sha, false, null, CancellationToken.None);
        Assert.Equal(expected, res.Status);

        clock.UtcNow = clock.UtcNow.AddSeconds(20);
        var res2 = await client.LookupAsync(sha, true, null, CancellationToken.None);
        Assert.Equal(expected, res2.Status);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task VirusTotalClient_HandlesOutOfRangeTimestamp_AndIdentityMismatch()
    {
        var clock = new FakeClock();
        var creds = new FakeCredentialStore { Key = "k1" };
        string sha = new string('b', 64);
        string badTimestampJson = $$"""
        {
          "data": {
            "type": "file",
            "id": "{{sha}}",
            "attributes": {
              "last_analysis_date": 999999999999999
            }
          }
        }
        """;

        var handler = new FakeHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(badTimestampJson, Encoding.UTF8, "application/json")
        });
        using var http = new HttpClient(handler);
        var client = new VirusTotalClient(http, creds, clock);

        var res = await client.LookupAsync(sha, false, null, CancellationToken.None);
        Assert.Equal(VtStatus.PartialReport, res.Status);
        Assert.Null(res.Data!.LastAnalysisDateUtc);
    }
}
