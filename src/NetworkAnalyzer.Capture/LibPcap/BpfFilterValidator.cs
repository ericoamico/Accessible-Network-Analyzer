using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Packets;
using SharpPcap.LibPcap;

namespace NetworkAnalyzer.Capture.LibPcap;

/// <summary>
/// Valida filtros de captura compilando-os com o libpcap, sem abrir interfaces.
/// O libpcap não informa a posição do erro; a mensagem original é apresentada com orientação de sintaxe.
/// </summary>
internal sealed class BpfFilterValidator : ICaptureFilterValidator
{
    public FilterValidationResult Validate(string expression, LinkType linkType)
    {
        if (string.IsNullOrWhiteSpace(expression))
        {
            return FilterValidationResult.Valid;
        }

        try
        {
            if (!PcapDevice.CheckFilter(expression, out var error))
            {
                return FilterValidationResult.Invalid(CaptureErrorTranslator.InvalidFilter(expression, error ?? "erro de sintaxe").Describe());
            }

            using var program = BpfProgram.TryCreate((PacketDotNet.LinkLayers)(ushort)linkType, expression, 1, 0);
            return program is null
                ? FilterValidationResult.Invalid($"O filtro de captura não é compatível com o tipo de enlace da interface ({linkType}).")
                : FilterValidationResult.Valid;
        }
        catch (Exception ex) when (SharpPcapBackend.IsNativeLibraryFailure(ex))
        {
            return FilterValidationResult.Invalid(
                "Não foi possível validar o filtro porque o driver de captura não está disponível. " +
                CaptureErrorTranslator.DriverMissing(OperatingSystem.IsWindows(), null).SuggestedAction);
        }
    }
}
