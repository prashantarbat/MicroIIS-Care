using System.Security;

namespace MicronIISSSLManager.Services;

/// <summary>
/// What the handoff folder holds for one host: the PFX to plan from, or why there is none. The
/// certificate itself is not carried here — the plan reads it through the same check a store write
/// makes, so there is one verdict, not two.
/// </summary>
public sealed record RenewalCandidate(bool Found, string Detail, string PfxPath);

/// <summary>
/// Where a renewal certificate comes from. The app does not talk to a CA: it locates what an external
/// client produced and validates it before any store write is planned.
/// </summary>
public interface IRenewalProvider
{
    string Name { get; }

    /// <summary>Read-only: locates this host's renewal certificate, or explains why there is none.</summary>
    RenewalCandidate Locate(string hostName);
}

/// <summary>
/// The PFX the operator's renewal client dropped in the handoff folder. Nothing is written, and the
/// certificate is the same file IIS would load once it is copied into the store.
/// </summary>
public sealed class HandoffFolderProvider : IRenewalProvider
{
    private readonly RenewalHandoffService _handoff;
    private readonly string _folder;
    private readonly SecureString? _password;

    public HandoffFolderProvider(RenewalHandoffService? handoff = null, string? folder = null, SecureString? password = null)
    {
        _handoff = handoff ?? new RenewalHandoffService();
        _folder = folder ?? RenewalHandoffService.DefaultFolder;
        _password = password;
    }

    public string Name => "handoff folder";

    public RenewalCandidate Locate(string hostName)
    {
        var host = (hostName ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        var inventory = _handoff.Read(_folder, _password);

        if (!inventory.FolderExists)
            return new RenewalCandidate(false, inventory.Error, "");

        if (RenewalHandoffService.FindForHost(inventory, host) is { } file)
            return new RenewalCandidate(true, $"{file.FileName} in {inventory.Folder}", file.FilePath);

        // Why there is no candidate: the folder is empty, the exact-named file is there but unusable,
        // or that name is simply absent. The wildcard file is deliberately not mentioned as an
        // alternative; see RenewalHandoffService.FindForHost.
        var expected = CcsService.CcsFileNameForHost(host);
        var exact = inventory.Files.FirstOrDefault(f => f.FileName.Equals(expected, StringComparison.OrdinalIgnoreCase));

        var detail = inventory.Files.Count == 0
            ? $"No PFX has been written to {inventory.Folder} yet."
            : exact is not null
                ? $"{exact.FileName} is in the handoff folder but is not usable here: {exact.Status}."
                : $"The handoff folder holds no {expected}.";

        return new RenewalCandidate(false, detail, "");
    }
}
