using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>State of one IIS security problem on this computer.</summary>
public enum IisPatchState
{
    Patched,
    MissingPatch,
    NoFixListed,
    NotInstalled,
    Unknown
}

/// <summary>One known IIS vulnerability and whether this computer has the fix.</summary>
public sealed class IisPatchVulnerability
{
    [DisplayName("CVE")]
    public string Cve { get; init; } = "";

    [DisplayName("CVSS")]
    public string CvssDisplay { get; init; } = "";

    [DisplayName("Problem")]
    public string Title { get; init; } = "";

    [DisplayName("What it can do")]
    public string WhatItDoes { get; init; } = "";

    [DisplayName("Used by attackers?")]
    public string Exploited { get; init; } = "";

    [DisplayName("Your server")]
    public string StatusText { get; init; } = "";

    [DisplayName("What to do")]
    public string FixText { get; init; } = "";

    [Browsable(false)]
    public string Severity { get; init; } = "";

    [Browsable(false)]
    public string CvssScore { get; init; } = "";

    [Browsable(false)]
    public string CvssVector { get; init; } = "";

    [Browsable(false)]
    public IisPatchState State { get; init; } = IisPatchState.Unknown;

    [Browsable(false)]
    public string Detail { get; init; } = "";
}

/// <summary>Result of checking the computer for the newest IIS security fixes.</summary>
public sealed class IisPatchCheckResult
{
    public string WindowsText { get; init; } = "";
    public bool IisInstalled { get; init; }
    public bool RestartPending { get; init; }
    public IReadOnlyList<IisPatchVulnerability> Items { get; init; } = Array.Empty<IisPatchVulnerability>();
    public string Headline { get; init; } = "";
    public string Advice { get; init; } = "";
    public int MissingCount { get; init; }
    public int NoFixCount { get; init; }

    /// <summary>Plain text that says which update list was used and when it was checked.</summary>
    public string SourceText { get; init; } = "";

    /// <summary>True when IIS is installed and at least one IIS fix is missing.</summary>
    public bool NeedsPatch => IisInstalled && MissingCount > 0;

    /// <summary>True when IIS is installed, all fixes are in, but Windows is waiting for a restart.</summary>
    public bool NeedsRestart =>
        IisInstalled && RestartPending && MissingCount == 0 &&
        Items.Any(item => item.State == IisPatchState.Patched);
}
