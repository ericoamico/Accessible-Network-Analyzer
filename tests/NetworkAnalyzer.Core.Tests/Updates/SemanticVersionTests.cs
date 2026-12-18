using NetworkAnalyzer.Core.Updates;

namespace NetworkAnalyzer.Core.Tests.Updates;

public class SemanticVersionTests
{
    [Theory]
    [InlineData("1.2.3", "1.2.3")]
    [InlineData("v0.4.0-preview.1", "0.4.0-preview.1")]
    [InlineData("0.1.0+abc123", "0.1.0")]
    [InlineData(" V10.20.30-rc.1+build.5 ", "10.20.30-rc.1")]
    public void Parse_AcceptsTagsAndIgnoresBuildMetadata(string text, string expected)
    {
        Assert.Equal(expected, SemanticVersion.Parse(text).ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("1.2")]
    [InlineData("1.2.3.4")]
    [InlineData("01.2.3")]
    [InlineData("1.2.3-")]
    [InlineData("1.2.3-preview..1")]
    [InlineData("1.2.3-01")]
    [InlineData("1.2.x")]
    [InlineData("latest")]
    public void TryParse_RejectsInvalidVersions(string text)
    {
        Assert.False(SemanticVersion.TryParse(text, out _));
        Assert.Throws<FormatException>(() => SemanticVersion.Parse(text));
    }

    [Fact]
    public void Ordering_FollowsSemVer()
    {
        string[] ordered =
        [
            "0.1.0", "0.4.0-alpha", "0.4.0-alpha.1", "0.4.0-alpha.beta", "0.4.0-beta", "0.4.0-beta.2", "0.4.0-beta.11",
            "0.4.0-preview.1", "0.4.0-preview.2", "0.4.0-rc.1", "0.4.0", "0.4.1", "0.10.0", "1.0.0",
        ];

        var versions = ordered.Select(SemanticVersion.Parse).ToList();
        for (var i = 1; i < versions.Count; i++)
        {
            Assert.True(versions[i - 1] < versions[i], $"{versions[i - 1]} deveria vir antes de {versions[i]}.");
        }

        Assert.Equal(versions, versions.AsEnumerable().Reverse().Order().ToList());
    }

    [Fact]
    public void Equality_IgnoresBuildMetadataAndPrefix()
    {
        Assert.Equal(SemanticVersion.Parse("v1.0.0+a"), SemanticVersion.Parse("1.0.0+b"));
        Assert.True(SemanticVersion.Parse("1.0.0") == SemanticVersion.Parse("v1.0.0"));
        Assert.True(SemanticVersion.Parse("1.0.0-rc.1").IsPrerelease);
        Assert.False(SemanticVersion.Parse("1.0.0").IsPrerelease);
    }
}
