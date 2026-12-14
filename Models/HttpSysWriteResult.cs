namespace MicronIISSSLManager.Models;

/// <summary>Outcome of writing one HTTP.sys certificate mapping.</summary>
public sealed class HttpSysWriteResult
{
    public bool Succeeded { get; init; }

    public string Message { get; init; } = "";

    public string Command { get; init; } = "";
}
