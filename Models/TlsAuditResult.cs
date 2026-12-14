namespace MicronIISSSLManager.Models;

public sealed record TlsProtocolCheck(
    string ProtocolName,
    bool Deprecated,
    bool Accepted,
    string CipherAlgorithm,
    int CipherStrength,
    string KeyExchangeAlgorithm,
    string HashAlgorithm,
    string Note);

public sealed record TlsAuditResult(
    string Target,
    string HostName,
    int Port,
    bool AnySucceeded,
    bool HasDeprecatedProtocols,
    bool HasWeakCiphers,
    string Summary,
    IReadOnlyList<TlsProtocolCheck> Checks);
