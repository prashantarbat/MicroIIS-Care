using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>One step a renewal would take, and whether it writes anything.</summary>
public sealed class RenewalRunStep
{
    [DisplayName("Step")]
    public string Step { get; init; } = "";

    [DisplayName("What it does")]
    public string Detail { get; init; } = "";

    [DisplayName("Writes")]
    public string Writes { get; init; } = "no";
}

/// <summary>
/// The dry-run plan for one binding: where its renewal certificate would come from, whether it is
/// usable, and what a commit would do. Ready is true only when a validated PFX is in hand. Nothing is
/// written, no client is started and no credential is read to build it.
/// </summary>
public sealed record RenewalRun(
    bool Ready,
    string Provider,
    string Summary,
    string Error,
    IReadOnlyList<RenewalRunStep> Steps);
