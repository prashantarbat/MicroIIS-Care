using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

public sealed record WindowsUpdateCandidate(
    string Title,
    IReadOnlyList<string> KbArticles,
    bool IsSecurityOrCritical,
    bool EulaAccepted,
    object ComUpdateObject);

public sealed record PatchInstallResult(
    bool Ok,
    bool NeedsRestart,
    int AvailableCount,
    int MatchedCount,
    int InstalledCount,
    string Summary,
    IReadOnlyList<string> InstalledTitles,
    string Error);

public sealed record PatchInstallProgress(
    string Message,
    int? Percent = null,
    bool IsDeterminate = false);

public sealed record WindowsUpdateHistoryEntry(
    DateTime DateLocal,
    string Title,
    string Operation,
    string Result,
    string HResultHex,
    string SupportUrl);

internal interface IWindowsUpdateSession
{
    IReadOnlyList<WindowsUpdateCandidate> SearchPendingUpdates();
    (int ResultCode, bool RebootRequired, string Error) DownloadAndInstall(
        IReadOnlyList<WindowsUpdateCandidate> candidates,
        IProgress<string>? progress);
    (int ResultCode, bool RebootRequired, string Error) DownloadAndInstall(
        IReadOnlyList<WindowsUpdateCandidate> candidates,
        IProgress<PatchInstallProgress>? progress,
        CancellationToken cancellationToken) =>
        DownloadAndInstall(
            candidates,
            progress is null ? null : new Progress<string>(msg => progress.Report(new PatchInstallProgress(msg))));
    IReadOnlyList<WindowsUpdateHistoryEntry> QueryHistory(int maxEntries) => Array.Empty<WindowsUpdateHistoryEntry>();
}

/// <summary>
/// Pure C# Windows Update Agent (WUA COM <c>Microsoft.Update.Session</c>) and offline
/// <c>wusa.exe</c> installer so security patches can be installed or forced directly from
/// MicroIIS-Care without PowerShell.
/// </summary>
public sealed partial class WindowsUpdatePatchInstaller
{
    [GeneratedRegex(@"KB\d{6,8}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KbRegex();

    private readonly IWindowsUpdateSession _session;
    private readonly Func<bool> _isAdmin;
    private readonly Action<string, string, string, string, bool> _recordJournal;

    public WindowsUpdatePatchInstaller()
        : this(new ComWindowsUpdateSession(), IsCurrentProcessAdministrator, DefaultRecordJournal)
    {
    }

    internal WindowsUpdatePatchInstaller(
        IWindowsUpdateSession session,
        Func<bool> isAdmin,
        Action<string, string, string, string, bool>? recordJournal = null)
    {
        _session = session;
        _isAdmin = isAdmin;
        _recordJournal = recordJournal ?? DefaultRecordJournal;
    }

    private static void DefaultRecordJournal(string action, string target, string detail, string verification, bool ok) =>
        _ = ChangeJournalService.Record(action, target, detail, verification, ok);

    public static IReadOnlyList<string> ExtractTargetKbs(IisPatchCheckResult result)
    {
        var kbs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in result.Items.Where(i => i.State == IisPatchState.MissingPatch))
        {
            CollectKbs(item.FixText, kbs);
            CollectKbs(item.Detail, kbs);
        }
        return kbs.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void CollectKbs(string? text, HashSet<string> sink)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        foreach (Match match in KbRegex().Matches(text))
            sink.Add(match.Value.ToUpperInvariant());
    }

    public static bool IsWsusManaged()
    {
        try
        {
            var val = Microsoft.Win32.Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
                "UseWUServer",
                0);
            return val is int i && i == 1;
        }
        catch
        {
            return false;
        }
    }

    public static string BuildCatalogSearchUrl(IReadOnlyList<string> kbs)
    {
        var first = kbs.FirstOrDefault(k => !string.IsNullOrWhiteSpace(k));
        var query = string.IsNullOrWhiteSpace(first) ? "IIS security update Windows" : first.Trim();
        return $"https://www.catalog.update.microsoft.com/Search.aspx?q={Uri.EscapeDataString(query)}";
    }

    public Task<PatchInstallResult> ScanAndInstallAsync(
        IReadOnlyList<string> targetKbs,
        bool forceAllPendingSecurityUpdates,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default) =>
        ScanAndInstallAsync(
            targetKbs,
            forceAllPendingSecurityUpdates,
            progress is null ? null : new Progress<PatchInstallProgress>(p => progress.Report(p.Message)),
            cancellationToken);

    public async Task<PatchInstallResult> ScanAndInstallAsync(
        IReadOnlyList<string> targetKbs,
        bool forceAllPendingSecurityUpdates,
        IProgress<PatchInstallProgress>? progress,
        CancellationToken cancellationToken = default)
    {
        if (!_isAdmin())
        {
            return new PatchInstallResult(
                false,
                false,
                0,
                0,
                0,
                "Administrator permission is needed to install Windows updates.",
                Array.Empty<string>(),
                "Run MicroIIS-Care as Administrator first.");
        }

        try
        {
            return await Task.Run(() =>
            {
                cancellationToken.ThrowIfCancellationRequested();
                progress?.Report(new PatchInstallProgress("Scanning Windows Update for pending updates…"));

                var pending = _session.SearchPendingUpdates();
                cancellationToken.ThrowIfCancellationRequested();

                if (pending.Count == 0)
                {
                    return new PatchInstallResult(
                        true,
                        false,
                        0,
                        0,
                        0,
                        "Windows Update found no pending software updates for this server.",
                        Array.Empty<string>(),
                        "");
                }

                var matched = SelectCandidates(pending, targetKbs, forceAllPendingSecurityUpdates);
                if (matched.Count == 0)
                {
                    var kbLabel = targetKbs.Count > 0 ? string.Join(", ", targetKbs) : "the checked IIS advisories";
                    return new PatchInstallResult(
                        true,
                        false,
                        pending.Count,
                        0,
                        0,
                        $"Windows Update reported {pending.Count} pending update(s), but none matched {kbLabel}. Try 'Force install all pending Windows security updates' or install a downloaded .msu file.",
                        Array.Empty<string>(),
                        "");
                }

                var installedTitles = new List<string>();
                var anyReboot = false;
                var lastResultCode = 2;

                for (var idx = 0; idx < matched.Count; idx++)
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        var cancelMsg = installedTitles.Count > 0
                            ? $"Cancelled after installing {installedTitles.Count} of {matched.Count} update(s)."
                            : "Update check was cancelled.";
                        return new PatchInstallResult(
                            installedTitles.Count > 0,
                            anyReboot,
                            pending.Count,
                            matched.Count,
                            installedTitles.Count,
                            cancelMsg,
                            installedTitles,
                            installedTitles.Count > 0 ? "" : "Cancelled.");
                    }

                    var candidate = matched[idx];
                    progress?.Report(new PatchInstallProgress($"Preparing update {idx + 1} of {matched.Count}: {candidate.Title}…", 0, false));

                    var (resultCode, rebootRequired, installError) = _session.DownloadAndInstall([candidate], progress, cancellationToken);
                    anyReboot |= rebootRequired;
                    lastResultCode = resultCode;

                    if (resultCode == 5)
                    {
                        var cancelMsg = installedTitles.Count > 0
                            ? $"Cancelled after installing {installedTitles.Count} of {matched.Count} update(s)."
                            : "Update installation was cancelled.";
                        return new PatchInstallResult(
                            installedTitles.Count > 0,
                            anyReboot,
                            pending.Count,
                            matched.Count,
                            installedTitles.Count,
                            cancelMsg,
                            installedTitles,
                            installedTitles.Count > 0 ? "" : "Cancelled.");
                    }

                    if (!string.IsNullOrEmpty(installError))
                    {
                        _recordJournal("IIS security patch install", candidate.Title, installError, "Failed.", false);
                        return new PatchInstallResult(
                            false,
                            anyReboot,
                            pending.Count,
                            matched.Count,
                            installedTitles.Count,
                            $"Installation failed on '{candidate.Title}': {installError}",
                            installedTitles,
                            installError);
                    }

                    if (resultCode is 2 or 3)
                        installedTitles.Add(candidate.Title);
                }

                var ok = installedTitles.Count > 0 && lastResultCode is 2 or 3;
                var summary = lastResultCode switch
                {
                    2 => $"Installed {installedTitles.Count} update(s) successfully." + (anyReboot ? " Restart Windows to finish." : ""),
                    3 => $"Installed {installedTitles.Count} update(s) with warnings." + (anyReboot ? " Restart Windows to finish." : ""),
                    5 => "Windows Update installation was cancelled.",
                    4 => "Windows Update failed (ResultCode 4). Check 'View Recent Windows Update History…' for the failing HRESULT, restart if a reboot is waiting, or install the .msu offline.",
                    _ => $"Windows Update finished with result code {lastResultCode}."
                };

                _recordJournal(
                    "IIS security patch install",
                    $"{installedTitles.Count} update(s)",
                    string.Join(" | ", installedTitles),
                    summary,
                    ok);

                return new PatchInstallResult(
                    ok,
                    anyReboot,
                    pending.Count,
                    matched.Count,
                    installedTitles.Count,
                    summary,
                    ok ? installedTitles : Array.Empty<string>(),
                    ok ? "" : summary);
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return new PatchInstallResult(false, false, 0, 0, 0, "Update check was cancelled.", Array.Empty<string>(), "Cancelled.");
        }
        catch (Exception ex) when (ex is TargetInvocationException or COMException or InvalidOperationException or MissingMethodException or UnauthorizedAccessException)
        {
            var err = DescribeComException("scan", ex);
            _recordJournal("IIS security patch install", "Windows Update", err, "Failed.", false);
            return new PatchInstallResult(false, false, 0, 0, 0, err, Array.Empty<string>(), err);
        }
    }

    internal static IReadOnlyList<WindowsUpdateCandidate> SelectCandidates(
        IReadOnlyList<WindowsUpdateCandidate> pending,
        IReadOnlyList<string> targetKbs,
        bool forceAllPendingSecurityUpdates)
    {
        if (forceAllPendingSecurityUpdates)
            return pending.Where(u => u.IsSecurityOrCritical || MatchesAnyKb(u, targetKbs)).ToList();

        if (targetKbs.Count == 0)
            return Array.Empty<WindowsUpdateCandidate>();

        return pending.Where(u => MatchesAnyKb(u, targetKbs)).ToList();
    }

    private static bool MatchesAnyKb(WindowsUpdateCandidate candidate, IReadOnlyList<string> targetKbs)
    {
        if (targetKbs.Count == 0) return false;
        foreach (var target in targetKbs)
        {
            var bare = target.StartsWith("KB", StringComparison.OrdinalIgnoreCase) ? target[2..] : target;
            if (candidate.KbArticles.Any(kb => kb.Equals(bare, StringComparison.OrdinalIgnoreCase) || kb.Equals(target, StringComparison.OrdinalIgnoreCase)))
                return true;
            if (candidate.Title.Contains(target, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public async Task<PatchInstallResult> InstallOfflineMsuAsync(
        string msuPath,
        CancellationToken cancellationToken = default)
    {
        if (!_isAdmin())
        {
            return new PatchInstallResult(
                false,
                false,
                0,
                0,
                0,
                "Administrator permission is needed to install a Windows update package (.msu).",
                Array.Empty<string>(),
                "Run MicroIIS-Care as Administrator first.");
        }

        if (string.IsNullOrWhiteSpace(msuPath) || !File.Exists(msuPath))
            return new PatchInstallResult(false, false, 0, 0, 0, "Selected .msu file was not found.", Array.Empty<string>(), "File not found.");

        var fullPath = Path.GetFullPath(msuPath);
        var wusa = Path.Combine(Environment.SystemDirectory, "wusa.exe");
        var psi = new ProcessStartInfo(wusa)
        {
            UseShellExecute = false,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add(fullPath);
        psi.ArgumentList.Add("/quiet");
        psi.ArgumentList.Add("/norestart");

        try
        {
            using var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start Windows Update Standalone Installer (wusa.exe).");
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

            var code = process.ExitCode;
            var fileName = Path.GetFileName(fullPath);
            var (ok, reboot, message) = InterpretWusaExitCode(code, fileName);

            _recordJournal("Offline .msu patch install", fileName, fullPath, message, ok);
            return new PatchInstallResult(
                ok,
                reboot,
                1,
                1,
                ok ? 1 : 0,
                message,
                ok ? [fileName] : Array.Empty<string>(),
                ok ? "" : message);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            _recordJournal("Offline .msu patch install", fullPath, ex.Message, "Failed.", false);
            return new PatchInstallResult(false, false, 0, 0, 0, ex.Message, Array.Empty<string>(), ex.Message);
        }
    }

    public IReadOnlyList<WindowsUpdateHistoryEntry> GetUpdateHistory(int maxEntries = 25)
    {
        try
        {
            return _session.QueryHistory(Math.Clamp(maxEntries, 1, 100));
        }
        catch (Exception ex) when (ex is TargetInvocationException or COMException or InvalidOperationException or MissingMethodException or UnauthorizedAccessException)
        {
            return
            [
                new WindowsUpdateHistoryEntry(
                    DateTime.Now,
                    "Could not read Windows Update history",
                    "Query",
                    DescribeComException("history", ex),
                    "",
                    "")
            ];
        }
    }

    public static IReadOnlyList<string> FindMatchingMsuFiles(
        string folderPath,
        IReadOnlyList<string> targetKbs,
        bool fallbackToAllIfNoKbMatch = true)
    {
        if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath))
            return Array.Empty<string>();

        var allMsu = Directory.EnumerateFiles(folderPath, "*.msu", SearchOption.TopDirectoryOnly)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (allMsu.Count == 0 || targetKbs.Count == 0)
            return fallbackToAllIfNoKbMatch ? allMsu : Array.Empty<string>();

        var matched = allMsu
            .Where(path =>
            {
                var name = Path.GetFileName(path);
                return targetKbs.Any(kb => name.Contains(kb, StringComparison.OrdinalIgnoreCase));
            })
            .ToList();

        return matched.Count > 0 ? matched : (fallbackToAllIfNoKbMatch ? allMsu : Array.Empty<string>());
    }

    public async Task<PatchInstallResult> InstallMsuBatchAsync(
        IReadOnlyList<string> msuFiles,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (!_isAdmin())
        {
            return new PatchInstallResult(
                false, false, 0, 0, 0,
                "Administrator permission is needed to install offline update packages (.msu).",
                Array.Empty<string>(),
                "Run MicroIIS-Care as Administrator first.");
        }

        var files = msuFiles.Where(f => !string.IsNullOrWhiteSpace(f) && File.Exists(f)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (files.Count == 0)
            return new PatchInstallResult(false, false, 0, 0, 0, "No .msu files were found to install.", Array.Empty<string>(), "No .msu files.");

        var installed = new List<string>();
        var anyReboot = false;
        var errors = new List<string>();

        for (var i = 0; i < files.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var file = files[i];
            progress?.Report($"Installing offline package {i + 1} of {files.Count}: {Path.GetFileName(file)}…");

            var single = await InstallOfflineMsuAsync(file, cancellationToken).ConfigureAwait(false);
            anyReboot |= single.NeedsRestart;
            if (single.Ok)
                installed.AddRange(single.InstalledTitles);
            else if (!string.IsNullOrWhiteSpace(single.Error))
                errors.Add(single.Error);
        }

        var ok = installed.Count > 0 && errors.Count == 0;
        var summary = errors.Count == 0
            ? $"Processed {installed.Count} offline .msu package(s) cleanly." + (anyReboot ? " Restart Windows to complete." : "")
            : $"Installed {installed.Count} of {files.Count} package(s); {errors.Count} issue(s): {string.Join(" | ", errors.Take(3))}";

        return new PatchInstallResult(ok, anyReboot, files.Count, files.Count, installed.Count, summary, installed, string.Join("; ", errors));
    }

    internal static string FormatWuaResultError(string phase, int resultCode, int hResult)
    {
        var hex = hResult != 0 ? $"0x{hResult:X8}" : "none";
        var hint = unchecked((uint)hResult) switch
        {
            0x80240016 => "Another Windows Update install is already running, or a server restart is still pending first. Reboot Windows and try again.",
            0x80240017 => "The update does not apply to this Windows Server build.",
            0x80240022 => "Windows Servicing failed while applying the update. Reboot if a restart is waiting, or install the standalone .msu from Microsoft Update Catalog.",
            0x800F0922 => "Windows Servicing (CBS) failed to stage the update (often caused by a pending reboot or low System Reserved space). Restart Windows first, then retry.",
            0x800F081F => "Required Windows servicing source files were missing (try 'DISM /Online /Cleanup-Image /RestoreHealth' as Administrator).",
            0x80070070 => "Not enough free disk space on the system drive.",
            0x80070005 => "Access denied. Run MicroIIS-Care as Administrator.",
            0x8024401C => "Windows Update request timed out reaching Microsoft Update or WSUS (0x8024401C). Check internet/WSUS connectivity or proxy, or download the standalone .msu from Microsoft Update Catalog and use 'Install Offline Update File (.msu)…'.",
            0x8024402C or 0x80072EE7 or 0x80072EFD or 0x8024401F or 0x80244022 or 0x8024402F => "Could not reach Microsoft Update / WSUS. Download the .msu from Microsoft Update Catalog and use 'Install Offline Update File (.msu)…'.",
            _ => "Open 'Install / Force Patches… -> View Recent Windows Update History…' for details, restart if a reboot is waiting, or try the offline .msu package."
        };

        return $"Windows Update {phase} failed (ResultCode {resultCode}, HRESULT {hex}). {hint}";
    }

    internal static string DescribeComException(string phase, Exception ex)
    {
        var root = ex is TargetInvocationException tie && tie.InnerException is not null
            ? tie.InnerException
            : ex;

        if (root is COMException com && com.HResult != 0)
            return FormatWuaResultError(phase, 4, com.HResult);

        return $"Windows Update {phase} error: {root.Message}";
    }

    internal static (bool Ok, bool NeedsRestart, string Message) InterpretWusaExitCode(int exitCode, string fileName) =>
        exitCode switch
        {
            0 => (true, false, $"Installed '{fileName}' successfully."),
            3010 => (true, true, $"Installed '{fileName}' successfully. Restart Windows to complete installation."),
            2359302 => (true, false, $"'{fileName}' is already installed on this server."),
            unchecked((int)0x80240017) => (false, false, $"'{fileName}' does not apply to this version or build of Windows."),
            1223 or unchecked((int)0x800704C7) => (false, false, $"Installation of '{fileName}' was cancelled."),
            _ => (false, false, $"Windows Update Standalone Installer (wusa.exe) returned exit code {exitCode} (0x{exitCode:X8}).")
        };

    private static bool IsCurrentProcessAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
}

internal sealed class ComWindowsUpdateSession : IWindowsUpdateSession
{
    public IReadOnlyList<WindowsUpdateCandidate> SearchPendingUpdates()
    {
        var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session")
                          ?? throw new InvalidOperationException("Windows Update Agent COM interface (Microsoft.Update.Session) is not available.");
        var session = Activator.CreateInstance(sessionType)
                      ?? throw new InvalidOperationException("Could not create Microsoft.Update.Session.");

        var searcher = Invoke(session, "CreateUpdateSearcher");
        object result;
        try
        {
            result = Invoke(searcher, "Search", "IsInstalled=0 and Type='Software' and IsHidden=0");
        }
        catch (Exception ex) when (IsNetworkWuaFailure(ex))
        {
            try
            {
                // Fall back once to locally cached Windows Update metadata when online WSUS/MU times out (e.g. 0x8024401C).
                SetProp(searcher, "Online", false);
                result = Invoke(searcher, "Search", "IsInstalled=0 and Type='Software' and IsHidden=0");
            }
            catch
            {
                throw ex is TargetInvocationException tie && tie.InnerException is not null ? tie.InnerException : ex;
            }
        }
        var updates = GetProp(result, "Updates");
        var count = Convert.ToInt32(GetProp(updates, "Count"));

        var list = new List<WindowsUpdateCandidate>(count);
        for (var i = 0; i < count; i++)
        {
            var item = GetProp(updates, "Item", i);
            var title = Convert.ToString(GetProp(item, "Title")) ?? "Windows Update";
            var eulaAccepted = Convert.ToBoolean(GetProp(item, "EulaAccepted"));

            var kbIds = new List<string>();
            var kbCollection = GetProp(item, "KBArticleIDs");
            var kbCount = Convert.ToInt32(GetProp(kbCollection, "Count"));
            for (var k = 0; k < kbCount; k++)
            {
                var kb = Convert.ToString(GetProp(kbCollection, "Item", k));
                if (!string.IsNullOrWhiteSpace(kb))
                    kbIds.Add(kb.Trim());
            }

            var isSecurity = false;
            var categories = GetProp(item, "Categories");
            var catCount = Convert.ToInt32(GetProp(categories, "Count"));
            for (var c = 0; c < catCount; c++)
            {
                var cat = GetProp(categories, "Item", c);
                var catName = Convert.ToString(GetProp(cat, "Name")) ?? "";
                if (catName.Contains("Security", StringComparison.OrdinalIgnoreCase) ||
                    catName.Contains("Critical", StringComparison.OrdinalIgnoreCase) ||
                    catName.Contains("Update Rollups", StringComparison.OrdinalIgnoreCase))
                {
                    isSecurity = true;
                    break;
                }
            }

            list.Add(new WindowsUpdateCandidate(title, kbIds, isSecurity, eulaAccepted, item));
        }

        return list;
    }

    public (int ResultCode, bool RebootRequired, string Error) DownloadAndInstall(
        IReadOnlyList<WindowsUpdateCandidate> candidates,
        IProgress<string>? progress) =>
        DownloadAndInstall(
            candidates,
            progress is null ? null : new Progress<PatchInstallProgress>(p => progress.Report(p.Message)),
            CancellationToken.None);

    public (int ResultCode, bool RebootRequired, string Error) DownloadAndInstall(
        IReadOnlyList<WindowsUpdateCandidate> candidates,
        IProgress<PatchInstallProgress>? progress,
        CancellationToken cancellationToken)
    {
        var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session")!;
        var session = Activator.CreateInstance(sessionType)!;
        var collType = Type.GetTypeFromProgID("Microsoft.Update.UpdateColl")
                       ?? throw new InvalidOperationException("Microsoft.Update.UpdateColl is unavailable.");
        var collection = Activator.CreateInstance(collType)!;
        var toDownload = Activator.CreateInstance(collType)!;
        var downloadCount = 0;

        foreach (var candidate in candidates)
        {
            if (!candidate.EulaAccepted)
                Invoke(candidate.ComUpdateObject, "AcceptEula");
            Invoke(collection, "Add", candidate.ComUpdateObject);

            var alreadyDownloaded = false;
            try { alreadyDownloaded = Convert.ToBoolean(GetProp(candidate.ComUpdateObject, "IsDownloaded")); } catch { }
            if (!alreadyDownloaded)
            {
                Invoke(toDownload, "Add", candidate.ComUpdateObject);
                downloadCount++;
            }
        }

        if (downloadCount > 0)
        {
            var (dlCode, dlErr) = RunDownloadWithProgress(session, toDownload, downloadCount, progress, cancellationToken);
            if (cancellationToken.IsCancellationRequested || dlCode == 5)
                return (5, false, "Cancelled.");
            if (dlCode is not (2 or 3))
                return (dlCode, false, dlErr.Length > 0 ? dlErr : $"Update download failed (result code {dlCode}).");
        }
        else
        {
            progress?.Report(new PatchInstallProgress("Update already cached locally — preparing Windows Servicing install…", 0, false));
        }

        var installer = Invoke(session, "CreateUpdateInstaller");
        try
        {
            if (Convert.ToBoolean(GetProp(installer, "RebootRequiredBeforeInstallation")))
            {
                return (4, true,
                    "Windows already requires a restart before installing additional updates. Restart this server first, then run IIS security check again.");
            }
        }
        catch
        {
            // Optional WUA COM property.
        }

        var busyWaitSw = Stopwatch.StartNew();
        while (TryGetBoolProp(installer, "IsBusy"))
        {
            if (cancellationToken.IsCancellationRequested)
                return (5, false, "Cancelled.");
            progress?.Report(new PatchInstallProgress(
                $"Waiting for another background Windows Update task to finish ({busyWaitSw.Elapsed:mm\\:ss})…",
                null,
                false));
            Thread.Sleep(1000);
        }

        SetProp(installer, "Updates", collection);
        return RunInstallWithProgress(installer, candidates.Count, progress, cancellationToken);
    }

    private static (int ResultCode, string Error) RunDownloadWithProgress(
        object session,
        object toDownload,
        int count,
        IProgress<PatchInstallProgress>? progress,
        CancellationToken cancellationToken)
    {
        var downloader = Invoke(session, "CreateUpdateDownloader");
        SetProp(downloader, "Updates", toDownload);

        object? job = null;
        try
        {
            job = InvokeAllowNull(downloader, "BeginDownload", null, null, null);
        }
        catch (Exception ex) when (ex is COMException or MissingMethodException or TargetInvocationException)
        {
            job = null;
        }

        if (job is null)
        {
            progress?.Report(new PatchInstallProgress($"Downloading {count} update(s)…", null, false));
            var syncRes = Invoke(downloader, "Download");
            var syncCode = Convert.ToInt32(GetProp(syncRes, "ResultCode"));
            var syncErr = syncCode is 2 or 3 or 5 ? "" : WindowsUpdatePatchInstaller.FormatWuaResultError("download", syncCode, ExtractWuaHResult(syncRes));
            return (syncCode, syncErr);
        }

        var sw = Stopwatch.StartNew();
        var abortSent = false;
        while (!Convert.ToBoolean(GetProp(job, "IsCompleted")))
        {
            if (cancellationToken.IsCancellationRequested && !abortSent)
            {
                abortSent = true;
                progress?.Report(new PatchInstallProgress("Cancelling Windows Update download…", null, false));
                try { Invoke(job, "RequestAbort"); } catch { }
            }

            try
            {
                var prog = GetProp(job, "GetProgress");
                var pct = Math.Clamp(Convert.ToInt32(GetProp(prog, "PercentComplete")), 0, 100);
                var totalBytes = TryGetLongProp(prog, "TotalBytesToDownload");
                var doneBytes = TryGetLongProp(prog, "CurrentUpdateBytesDownloaded");
                if (doneBytes <= 0)
                    doneBytes = TryGetLongProp(prog, "TotalBytesDownloaded");

                var sizeInfo = totalBytes > 0
                    ? $" ({doneBytes / (1024d * 1024d):0.#} / {totalBytes / (1024d * 1024d):0.#} MB)"
                    : "";
                var msg = abortSent
                    ? $"Cancelling download ({pct}%) — {sw.Elapsed:mm\\:ss}…"
                    : $"Downloading {count} update(s): {pct}%{sizeInfo} — {sw.Elapsed:mm\\:ss} elapsed";
                progress?.Report(new PatchInstallProgress(msg, pct, true));
            }
            catch
            {
                progress?.Report(new PatchInstallProgress($"Downloading {count} update(s)… {sw.Elapsed:mm\\:ss} elapsed", null, false));
            }

            Thread.Sleep(500);
        }

        var downloadResult = Invoke(downloader, "EndDownload", job);
        var downloadCode = Convert.ToInt32(GetProp(downloadResult, "ResultCode"));
        var downloadErr = downloadCode is 2 or 3 or 5 ? "" : WindowsUpdatePatchInstaller.FormatWuaResultError("download", downloadCode, ExtractWuaHResult(downloadResult));
        return (downloadCode, downloadErr);
    }

    private static (int ResultCode, bool RebootRequired, string Error) RunInstallWithProgress(
        object installer,
        int count,
        IProgress<PatchInstallProgress>? progress,
        CancellationToken cancellationToken)
    {
        object? job = null;
        try
        {
            job = InvokeAllowNull(installer, "BeginInstall", null, null, null);
        }
        catch (Exception ex) when (ex is COMException or MissingMethodException or TargetInvocationException)
        {
            job = null;
        }

        if (job is null)
        {
            progress?.Report(new PatchInstallProgress($"Installing {count} update(s) (this may take several minutes)…", null, false));
            var syncRes = Invoke(installer, "Install");
            var syncCode = Convert.ToInt32(GetProp(syncRes, "ResultCode"));
            var syncReboot = Convert.ToBoolean(GetProp(syncRes, "RebootRequired"));
            var syncErr = syncCode is 2 or 3 or 5 ? "" : WindowsUpdatePatchInstaller.FormatWuaResultError("installation", syncCode, ExtractWuaHResult(syncRes));
            return (syncCode, syncReboot, syncErr);
        }

        var sw = Stopwatch.StartNew();
        var abortSent = false;
        while (!Convert.ToBoolean(GetProp(job, "IsCompleted")))
        {
            if (cancellationToken.IsCancellationRequested && !abortSent)
            {
                abortSent = true;
                progress?.Report(new PatchInstallProgress("Abort requested — waiting for Windows Update Servicing to stop safely…", null, false));
                try { Invoke(job, "RequestAbort"); } catch { }
            }

            try
            {
                var prog = GetProp(job, "GetProgress");
                var pct = Math.Clamp(Convert.ToInt32(GetProp(prog, "PercentComplete")), 0, 100);
                var msg = abortSent
                    ? $"Cancelling installation ({pct}%) — waiting for Windows Servicing ({sw.Elapsed:mm\\:ss})…"
                    : $"Installing {count} update(s): {pct}% complete — {sw.Elapsed:mm\\:ss} elapsed (Windows Server cumulative updates can take 10–25 min)";
                progress?.Report(new PatchInstallProgress(msg, pct, true));
            }
            catch
            {
                progress?.Report(new PatchInstallProgress($"Installing {count} update(s)… {sw.Elapsed:mm\\:ss} elapsed", null, false));
            }

            Thread.Sleep(500);
        }

        var installResult = Invoke(installer, "EndInstall", job);
        var installCode = Convert.ToInt32(GetProp(installResult, "ResultCode"));
        var reboot = Convert.ToBoolean(GetProp(installResult, "RebootRequired"));
        var err = installCode is 2 or 3 or 5 ? "" : WindowsUpdatePatchInstaller.FormatWuaResultError("installation", installCode, ExtractWuaHResult(installResult));
        return (installCode, reboot, err);
    }

    private static int ExtractWuaHResult(object result)
    {
        try
        {
            var perUpdate = Invoke(result, "GetUpdateResult", 0);
            var itemHr = Convert.ToInt32(GetProp(perUpdate, "HResult"));
            if (itemHr != 0)
                return itemHr;
        }
        catch
        {
            // Fall through to aggregate HResult.
        }

        try
        {
            return Convert.ToInt32(GetProp(result, "HResult"));
        }
        catch
        {
            return 0;
        }
    }

    public IReadOnlyList<WindowsUpdateHistoryEntry> QueryHistory(int maxEntries)
    {
        var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session")
                          ?? throw new InvalidOperationException("Microsoft.Update.Session COM interface is not available.");
        var session = Activator.CreateInstance(sessionType)
                      ?? throw new InvalidOperationException("Could not create Microsoft.Update.Session.");

        var searcher = Invoke(session, "CreateUpdateSearcher");
        var total = Convert.ToInt32(Invoke(searcher, "GetTotalHistoryCount"));
        if (total <= 0)
            return Array.Empty<WindowsUpdateHistoryEntry>();

        var take = Math.Min(total, Math.Max(1, maxEntries));
        var history = Invoke(searcher, "QueryHistory", 0, take);
        var count = Convert.ToInt32(GetProp(history, "Count"));

        var list = new List<WindowsUpdateHistoryEntry>(count);
        for (var i = 0; i < count; i++)
        {
            var entry = GetProp(history, "Item", i);
            var dateObj = GetProp(entry, "Date");
            var dateLocal = dateObj is DateTime dt ? dt.ToLocalTime() : DateTime.Now;
            var title = Convert.ToString(GetProp(entry, "Title")) ?? "Windows Update";
            var opCode = Convert.ToInt32(GetProp(entry, "Operation"));
            var resCode = Convert.ToInt32(GetProp(entry, "ResultCode"));
            var hResult = Convert.ToInt32(GetProp(entry, "HResult"));
            var supportUrl = "";
            try { supportUrl = Convert.ToString(GetProp(entry, "SupportUrl")) ?? ""; } catch { /* optional COM property */ }

            var opText = opCode switch { 1 => "Install", 2 => "Uninstall", _ => $"Op {opCode}" };
            var resText = resCode switch
            {
                0 => "Not Started",
                1 => "In Progress",
                2 => "Succeeded",
                3 => "Succeeded With Errors",
                4 => "Failed",
                5 => "Aborted",
                _ => $"Code {resCode}"
            };
            list.Add(new WindowsUpdateHistoryEntry(dateLocal, title, opText, resText, $"0x{hResult:X8}", supportUrl));
        }
        return list;
    }

    private static bool IsNetworkWuaFailure(Exception ex)
    {
        var root = ex is TargetInvocationException tie && tie.InnerException is not null ? tie.InnerException : ex;
        if (root is not COMException com)
            return false;

        return unchecked((uint)com.HResult) is
            0x8024401C or 0x8024402C or 0x80072EE7 or 0x80072EFD or 0x8024401F or 0x80244022 or 0x8024402F;
    }

    private static object Invoke(object target, string method, params object[] args) =>
        target.GetType().InvokeMember(method, BindingFlags.InvokeMethod, null, target, args)
        ?? throw new InvalidOperationException($"COM call {method} returned null.");

    private static object? InvokeAllowNull(object target, string method, params object?[] args) =>
        target.GetType().InvokeMember(method, BindingFlags.InvokeMethod, null, target, args);

    private static bool TryGetBoolProp(object target, string prop)
    {
        try { return Convert.ToBoolean(GetProp(target, prop)); } catch { return false; }
    }

    private static long TryGetLongProp(object target, string prop)
    {
        try { return Convert.ToInt64(GetProp(target, prop)); } catch { return 0; }
    }

    private static object GetProp(object target, string prop, params object[] args) =>
        target.GetType().InvokeMember(prop, BindingFlags.GetProperty, null, target, args)
        ?? throw new InvalidOperationException($"COM property {prop} returned null.");

    private static void SetProp(object target, string prop, object value) =>
        target.GetType().InvokeMember(prop, BindingFlags.SetProperty, null, target, [value]);
}
