namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Registros da IANA usados pelo dissector TLS (somente valores conhecidos; os demais aparecem numéricos).</summary>
internal static class TlsNames
{
    public static readonly Dictionary<ulong, string> ContentTypes = new()
    {
        [20] = "Change Cipher Spec",
        [21] = "Alert",
        [22] = "Handshake",
        [23] = "Application Data",
        [24] = "Heartbeat",
    };

    public static readonly Dictionary<ulong, string> Versions = new()
    {
        [0x0300] = "SSL 3.0",
        [0x0301] = "TLS 1.0",
        [0x0302] = "TLS 1.1",
        [0x0303] = "TLS 1.2",
        [0x0304] = "TLS 1.3",
    };

    public static readonly Dictionary<ulong, string> HandshakeTypes = new()
    {
        [0] = "Hello Request",
        [1] = "Client Hello",
        [2] = "Server Hello",
        [4] = "New Session Ticket",
        [5] = "End of Early Data",
        [8] = "Encrypted Extensions",
        [11] = "Certificate",
        [12] = "Server Key Exchange",
        [13] = "Certificate Request",
        [14] = "Server Hello Done",
        [15] = "Certificate Verify",
        [16] = "Client Key Exchange",
        [20] = "Finished",
        [24] = "Key Update",
    };

    public static readonly Dictionary<ulong, string> AlertLevels = new()
    {
        [1] = "Aviso",
        [2] = "Fatal",
    };

    public static readonly Dictionary<ulong, string> AlertDescriptions = new()
    {
        [0] = "close_notify",
        [10] = "unexpected_message",
        [20] = "bad_record_mac",
        [22] = "record_overflow",
        [40] = "handshake_failure",
        [42] = "bad_certificate",
        [43] = "unsupported_certificate",
        [44] = "certificate_revoked",
        [45] = "certificate_expired",
        [46] = "certificate_unknown",
        [47] = "illegal_parameter",
        [48] = "unknown_ca",
        [49] = "access_denied",
        [50] = "decode_error",
        [51] = "decrypt_error",
        [70] = "protocol_version",
        [71] = "insufficient_security",
        [80] = "internal_error",
        [86] = "inappropriate_fallback",
        [90] = "user_canceled",
        [100] = "no_renegotiation",
        [109] = "missing_extension",
        [110] = "unsupported_extension",
        [112] = "unrecognized_name",
        [116] = "certificate_required",
        [120] = "no_application_protocol",
    };

    public static readonly Dictionary<ulong, string> Extensions = new()
    {
        [0] = "server_name",
        [1] = "max_fragment_length",
        [5] = "status_request",
        [10] = "supported_groups",
        [11] = "ec_point_formats",
        [13] = "signature_algorithms",
        [16] = "application_layer_protocol_negotiation",
        [18] = "signed_certificate_timestamp",
        [21] = "padding",
        [22] = "encrypt_then_mac",
        [23] = "extended_master_secret",
        [27] = "compress_certificate",
        [28] = "record_size_limit",
        [35] = "session_ticket",
        [41] = "pre_shared_key",
        [42] = "early_data",
        [43] = "supported_versions",
        [44] = "cookie",
        [45] = "psk_key_exchange_modes",
        [49] = "post_handshake_auth",
        [50] = "signature_algorithms_cert",
        [51] = "key_share",
        [57] = "quic_transport_parameters",
        [0xfe0d] = "encrypted_client_hello",
        [0xff01] = "renegotiation_info",
    };

    public static readonly Dictionary<ulong, string> Groups = new()
    {
        [23] = "secp256r1",
        [24] = "secp384r1",
        [25] = "secp521r1",
        [29] = "x25519",
        [30] = "x448",
        [256] = "ffdhe2048",
        [257] = "ffdhe3072",
        [258] = "ffdhe4096",
        [0x11ec] = "X25519MLKEM768",
    };

    public static readonly Dictionary<ulong, string> CipherSuites = new()
    {
        [0x0000] = "TLS_NULL_WITH_NULL_NULL",
        [0x0004] = "TLS_RSA_WITH_RC4_128_MD5",
        [0x0005] = "TLS_RSA_WITH_RC4_128_SHA",
        [0x000a] = "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        [0x002f] = "TLS_RSA_WITH_AES_128_CBC_SHA",
        [0x0033] = "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        [0x0035] = "TLS_RSA_WITH_AES_256_CBC_SHA",
        [0x0039] = "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        [0x003c] = "TLS_RSA_WITH_AES_128_CBC_SHA256",
        [0x003d] = "TLS_RSA_WITH_AES_256_CBC_SHA256",
        [0x0067] = "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        [0x006b] = "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        [0x009c] = "TLS_RSA_WITH_AES_128_GCM_SHA256",
        [0x009d] = "TLS_RSA_WITH_AES_256_GCM_SHA384",
        [0x009e] = "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        [0x009f] = "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        [0x00ff] = "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        [0x1301] = "TLS_AES_128_GCM_SHA256",
        [0x1302] = "TLS_AES_256_GCM_SHA384",
        [0x1303] = "TLS_CHACHA20_POLY1305_SHA256",
        [0x1304] = "TLS_AES_128_CCM_SHA256",
        [0x1305] = "TLS_AES_128_CCM_8_SHA256",
        [0x5600] = "TLS_FALLBACK_SCSV",
        [0xc009] = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        [0xc00a] = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        [0xc013] = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        [0xc014] = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        [0xc023] = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        [0xc024] = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        [0xc027] = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        [0xc028] = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        [0xc02b] = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        [0xc02c] = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        [0xc02f] = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        [0xc030] = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        [0xcca8] = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        [0xcca9] = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        [0xccaa] = "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    };

    /// <summary>Valores GREASE (RFC 8701): 0x0A0A, 0x1A1A, ..., 0xFAFA.</summary>
    public static bool IsGrease(int value) => (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff);

    public static string Name(Dictionary<ulong, string> table, int value) =>
        IsGrease(value) ? "GREASE"
        : table.TryGetValue((ulong)value, out var name) ? name
        : string.Create(System.Globalization.CultureInfo.InvariantCulture, $"Desconhecido (0x{value:x4})");
}
