using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Storage.PacketStore;

public sealed class SpillPacketStoreFactory(ITemporaryStorage temporaryStorage, ILoggerFactory loggerFactory) : IPacketStoreFactory
{
    public const string ApplicationName = "Accessible Network Analyzer";

    public IWritablePacketStore CreateSpillStore(string sourceName) =>
        new SpillPacketStore(
            temporaryStorage.CreateFilePath("capture", ".pcapng"),
            sourceName,
            ApplicationName,
            loggerFactory.CreateLogger<SpillPacketStore>());
}
