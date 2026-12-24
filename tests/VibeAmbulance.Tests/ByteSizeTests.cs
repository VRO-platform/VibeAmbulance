using VibeAmbulance.Core;
using Xunit;

namespace VibeAmbulance.Tests;

public class ByteSizeTests
{
    [Theory]
    [InlineData(0, "0 Б")]
    [InlineData(500, "500 Б")]
    [InlineData(1024, "1 КБ")]
    [InlineData(1536, "1,5 КБ")]
    [InlineData(1048576, "1 МБ")]
    [InlineData(1073741824, "1 ГБ")]
    [InlineData(1610612736, "1,5 ГБ")]
    [InlineData(1099511627776, "1 ТБ")]
    public void Format_ReturnsExpectedRussianString(long bytes, string expected)
    {
        var result = ByteSize.Format(bytes);
        Assert.Equal(expected, result);
    }

    [Fact]
    public void Format_NegativeBytes_ReturnsMinusPrefix()
    {
        var result = ByteSize.Format(-1024);
        Assert.Equal("-1 КБ", result);
    }
}
