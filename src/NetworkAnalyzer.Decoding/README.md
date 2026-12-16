# NetworkAnalyzer.Decoding

Motor de dissecação gerenciado (*span-based*): registro de protocolos e campos, tabelas de despacho (ethertype, número de protocolo IP, portas) e dissectors por protocolo. Implementa `IPacketDissector` e `IFieldRegistry` de `NetworkAnalyzer.Core.Decoding`.

O contrato de *plug-in* por protocolo (`IProtocolDissector`) e o `DissectionContext` (um `ref struct`) ficam **neste projeto**, não no Core, porque são detalhes internos do motor gerenciado. Outro motor (por exemplo, um baseado em TShark) implementaria apenas `IPacketDissector`.

**Estado:** projeto criado na Etapa 1, sem código ainda. A implementação começa na Etapa 3.
