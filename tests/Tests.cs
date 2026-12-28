using System.Linq;
using ContentGuard;
using Xunit;

public class Tests
{
    [Theory]
    [InlineData("example.com", "example.com")]
    [InlineData("  HTTPS://www.Example.com:443/a?b#c ", "example.com")]
    [InlineData("old.reddit.com", "old.reddit.com")]
    [InlineData("user@example.com", "example.com")]
    [InlineData("bücher.de", "xn--bcher-kva.de")]
    [InlineData("example", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    [InlineData("two words.com", null)]
    [InlineData("1.2.3.4", null)]
    [InlineData("a.com\nallow=b.com", null)]
    public void Normalizes(string input, string expected) => Assert.Equal(expected, Sites.Normalize(input));

    [Fact]
    public void BuiltInSitesAreAllValid() => Assert.All(Sites.BuiltIn, s => Assert.Equal(s, Sites.Normalize(s)));

    [Fact]
    public void AllowedSitesWinOverBlockedOnes()
    {
        var blocked = Sites.Blocked(new[] { "a.com", "x.b.com", "notb.com" }, new[] { "b.com", "playboy.com" });
        Assert.Contains("a.com", blocked);
        Assert.Contains("notb.com", blocked);
        Assert.DoesNotContain("x.b.com", blocked);
        Assert.DoesNotContain("playboy.com", blocked);
    }

    [Theory]
    [InlineData("")]
    [InlineData("127.0.0.1 localhost")]
    [InlineData("127.0.0.1 localhost\r\n")]
    [InlineData("# mine\n\n10.0.0.1 printer\n")]
    public void HostsFileIsRestoredExactly(string original)
    {
        var once = HostsFile.With(original, new[] { "a.com" });
        Assert.StartsWith(original, once);
        Assert.Contains("0.0.0.0 www.a.com\r\n", once);
        Assert.Equal(once, HostsFile.With(once, new[] { "a.com" })); // repeated runs never grow the file
        Assert.Equal(original, HostsFile.Without(once));
    }

    [Fact]
    public void DamagedSectionIsCleanedWithoutTouchingOtherLines()
    {
        var hosts = HostsFile.With("1.1.1.1 before\r\n", new[] { "a.com" }).Replace("# END Content Guard\r\n", "") + "2.2.2.2 after\r\n";
        Assert.Equal("1.1.1.1 before\r\n2.2.2.2 after\r\n", HostsFile.Without(hosts));
    }

    [Fact]
    public void OldVersionLinesAreRemoved() => Assert.Equal("a b\r\nc d\r\n",
        HostsFile.WithoutLegacy("a b\r\n# PARENTAL-CONTROL: DO NOT EDIT\r\n127.0.0.1 x.com # PARENTAL-CONTROL\r\nc d\r\n"));

    [Fact]
    public void PasswordsAreCheckedAndNeverStoredReadable()
    {
        var hash = Password.Hash("correct horse");
        Assert.DoesNotContain("correct", hash);
        Assert.NotEqual(hash, Password.Hash("correct horse"));
        Assert.True(Password.Verify("correct horse", hash));
        Assert.False(Password.Verify("Correct horse", hash));
        Assert.False(Password.Verify("", hash));
        Assert.False(Password.Verify("", ""));
        Assert.False(Password.Verify("x", null));
    }

    [Fact]
    public void DnsRepliesAreUnderstood()
    {
        var q = DnsProbe.BuildQuery(0x1234, "example.com");
        Assert.Equal(29, q.Length);
        Assert.False(DnsProbe.HasAddress(q, 0x1234)); // a question is not an answer
        var reply = q.ToArray();
        reply[2] = 0x81; reply[3] = 0x80; reply[7] = 1;
        Assert.True(DnsProbe.HasAddress(reply, 0x1234));
        Assert.False(DnsProbe.HasAddress(reply, 0x9999));
        reply[3] = 0x83; // no such site
        Assert.False(DnsProbe.HasAddress(reply, 0x1234));
    }
}
