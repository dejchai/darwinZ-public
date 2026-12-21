using DarwinZ.Core.Contracts;

namespace DarwinZ.Core;

public sealed class SystemClock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}
