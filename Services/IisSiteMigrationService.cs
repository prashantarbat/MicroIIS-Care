using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Web.Administration;

namespace MicronIISSSLManager.Services;

public sealed record SiteVirtualDirectory(string ApplicationPath, string VirtualDirectoryPath, string PhysicalPath);

public sealed record SiteVirtualDirectoryMigration(
    string ApplicationPath,
    string VirtualDirectoryPath,
    string SourcePath,
    string DestinationPath);

public sealed record IisSiteMigrationPlan(
    long SiteId,
    string SiteName,
    string SourceRoot,
    string DestinationRoot,
    IReadOnlyList<SiteVirtualDirectoryMigration> Entries,
    IReadOnlyList<(string SourcePath, string DestinationPath)> CopyRoots);

public sealed record SiteMigrationResult(IisSiteMigrationPlan Plan, bool SiteWasRunning);

public sealed record SiteMigrationCleanupResult(bool Succeeded, string Detail);

public static class SiteMigrationPathPlanner
{
    private static readonly StringComparer PathComparer = StringComparer.OrdinalIgnoreCase;

    public static IisSiteMigrationPlan CreatePlan(
        long siteId,
        string siteName,
        IReadOnlyList<SiteVirtualDirectory> virtualDirectories,
        string destinationRoot)
    {
        if (virtualDirectories.Count == 0)
            throw new InvalidOperationException("The selected IIS site has no applications or virtual directories to migrate.");

        var entries = virtualDirectories
            .Select(v => new SiteVirtualDirectory(
                v.ApplicationPath,
                v.VirtualDirectoryPath,
                NormalizePhysicalPath(v.PhysicalPath)))
            .ToList();

        var root = entries.FirstOrDefault(v =>
            string.Equals(v.ApplicationPath, "/", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(v.VirtualDirectoryPath, "/", StringComparison.OrdinalIgnoreCase));
        if (root is null)
            throw new InvalidOperationException("The IIS site has no root application virtual directory; migration cannot determine a safe destination layout.");

        var sourceRoot = root.PhysicalPath;
        if (IsVolumeRoot(sourceRoot))
            throw new InvalidOperationException("The website root points to a drive or share root. Change it to a dedicated website folder before migrating.");

        var destination = NormalizePhysicalPath(destinationRoot);
        if (IsVolumeRoot(destination))
            throw new InvalidOperationException("Choose a dedicated destination folder, not a drive or share root.");

        foreach (var sourcePath in entries.Select(v => v.PhysicalPath).Distinct(PathComparer))
        {
            if (!Directory.Exists(sourcePath))
                throw new DirectoryNotFoundException($"IIS physical path does not exist: {sourcePath}");
            if (PathsOverlap(sourcePath, destination))
                throw new InvalidOperationException(
                    $"The destination '{destination}' overlaps an IIS source path '{sourcePath}'. Choose a separate folder.");
        }

        if (File.Exists(destination))
            throw new IOException($"The destination path is a file: {destination}");
        if (Directory.Exists(destination) && Directory.EnumerateFileSystemEntries(destination).Any())
            throw new IOException($"The destination folder must be empty: {destination}");

        var sourceDestinations = new Dictionary<string, string>(PathComparer);
        var destinationSources = new Dictionary<string, string>(PathComparer);
        var migrations = new List<SiteVirtualDirectoryMigration>();

        foreach (var entry in entries)
        {
            if (!sourceDestinations.TryGetValue(entry.PhysicalPath, out var target))
            {
                target = PathComparer.Equals(entry.PhysicalPath, sourceRoot)
                    ? destination
                    : IsWithin(sourceRoot, entry.PhysicalPath)
                        ? Path.Combine(destination, Path.GetRelativePath(sourceRoot, entry.PhysicalPath))
                        : Path.Combine(
                            destination,
                            "_iis-external",
                            SafeVirtualPath(entry.ApplicationPath),
                            SafeVirtualPath(entry.VirtualDirectoryPath));

                target = NormalizePhysicalPath(target);
                if (destinationSources.TryGetValue(target, out var existingSource) &&
                    !PathComparer.Equals(existingSource, entry.PhysicalPath))
                {
                    throw new InvalidOperationException(
                        $"Two different IIS physical paths would map to '{target}'. Resolve the virtual-directory layout before migrating.");
                }

                sourceDestinations.Add(entry.PhysicalPath, target);
                destinationSources.Add(target, entry.PhysicalPath);
            }

            migrations.Add(new SiteVirtualDirectoryMigration(
                entry.ApplicationPath,
                entry.VirtualDirectoryPath,
                entry.PhysicalPath,
                target));
        }

        var copyRoots = BuildCopyRoots(migrations);
        return new IisSiteMigrationPlan(siteId, siteName, sourceRoot, destination, migrations, copyRoots);
    }

    internal static string NormalizePhysicalPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new InvalidOperationException("An IIS virtual directory has an empty physical path.");

        var expanded = Environment.ExpandEnvironmentVariables(path.Trim());
        if (Regex.IsMatch(expanded, "%[^%]+%") || !Path.IsPathRooted(expanded))
            throw new InvalidOperationException($"IIS physical path is not a resolvable absolute path: {path}");

        var fullPath = Path.GetFullPath(expanded);
        var pathRoot = Path.GetPathRoot(fullPath)
            ?? throw new InvalidOperationException($"IIS physical path has no volume root: {path}");
        return fullPath.Length > pathRoot.Length
            ? fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            : pathRoot;
    }

    internal static bool IsWithin(string parent, string path)
    {
        var relative = Path.GetRelativePath(parent, path);
        return !Path.IsPathRooted(relative) &&
               relative != "." &&
               relative != ".." &&
               !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) &&
               !relative.StartsWith(".." + Path.AltDirectorySeparatorChar, StringComparison.Ordinal);
    }

    internal static bool PathsOverlap(string first, string second) =>
        PathComparer.Equals(first, second) || IsWithin(first, second) || IsWithin(second, first);

    internal static IReadOnlyList<string> GetOutermostSourcePaths(IReadOnlyList<SiteVirtualDirectoryMigration> entries)
    {
        var paths = entries.Select(e => e.SourcePath).Distinct(PathComparer).OrderBy(p => p.Length).ToList();
        return paths.Where(path => !paths.Any(other =>
            !PathComparer.Equals(path, other) && IsWithin(other, path))).ToList();
    }

    private static IReadOnlyList<(string SourcePath, string DestinationPath)> BuildCopyRoots(
        IReadOnlyList<SiteVirtualDirectoryMigration> entries)
    {
        var pairs = entries
            .Select(e => (e.SourcePath, e.DestinationPath))
            .GroupBy(pair => pair.SourcePath, PathComparer)
            .Select(group => group.First())
            .OrderBy(p => p.SourcePath.Length)
            .ToList();
        return pairs.Where(pair => !pairs.Any(parent =>
            !PathComparer.Equals(pair.SourcePath, parent.SourcePath) &&
            IsWithin(parent.SourcePath, pair.SourcePath) &&
            PathComparer.Equals(
                Path.Combine(parent.DestinationPath, Path.GetRelativePath(parent.SourcePath, pair.SourcePath)),
                pair.DestinationPath))).ToList();
    }

    private static bool IsVolumeRoot(string path) =>
        string.Equals(Path.GetPathRoot(path), path, StringComparison.OrdinalIgnoreCase);

    private static string SafeVirtualPath(string path)
    {
        var segments = path.Replace('/', '\\')
            .Trim('\\')
            .Split('\\', StringSplitOptions.RemoveEmptyEntries)
            .Select(segment =>
            {
                var escaped = Uri.EscapeDataString(segment);
                return escaped == "." ? "%2E" : escaped == ".." ? "%2E%2E" : escaped;
            })
            .ToArray();
        return segments.Length == 0 ? "_root" : Path.Combine(segments);
    }
}

public sealed class IisSiteMigrationService
{
    public IisSiteMigrationPlan Prepare(long siteId, string siteName, string destinationRoot)
    {
        using var manager = new ServerManager();
        var site = FindSite(manager, siteId, siteName);
        var virtualDirectories = site.Applications
            .SelectMany(application => application.VirtualDirectories.Select(directory =>
                new SiteVirtualDirectory(application.Path, directory.Path, directory.PhysicalPath)))
            .ToList();

        var plan = SiteMigrationPathPlanner.CreatePlan(site.Id, site.Name, virtualDirectories, destinationRoot);
        EnsureDestinationNotUsed(manager, plan);
        return plan;
    }

    private static void EnsureDestinationNotUsed(ServerManager manager, IisSiteMigrationPlan plan)
    {
        foreach (var otherSite in manager.Sites)
        foreach (var application in otherSite.Applications)
        foreach (var directory in application.VirtualDirectories)
        {
            var otherPath = SiteMigrationPathPlanner.NormalizePhysicalPath(directory.PhysicalPath);
            if (SiteMigrationPathPlanner.PathsOverlap(plan.DestinationRoot, otherPath))
            {
                throw new InvalidOperationException(
                    $"The destination overlaps a physical path currently used by IIS site '{otherSite.Name}': {otherPath}");
            }
        }
    }

    public SiteMigrationResult Migrate(IisSiteMigrationPlan plan)
    {
        EnsureNoReparsePoints(plan);
        EnsureDestinationStillAvailable(plan.DestinationRoot);

        var stagingRoot = plan.DestinationRoot + ".micron-migration-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6));
        Directory.CreateDirectory(stagingRoot);

        var siteWasRunning = false;
        try
        {
            foreach (var pair in plan.CopyRoots)
                RunRobocopy(pair.SourcePath, ToStagingPath(plan, stagingRoot, pair.DestinationPath), mirror: false);

            using (var manager = new ServerManager())
            {
                var site = FindSite(manager, plan.SiteId, plan.SiteName);
                var currentDirectories = GetVirtualDirectories(site);
                VerifyPlanUnchanged(plan, currentDirectories);
                if (site.State is not (ObjectState.Started or ObjectState.Stopped))
                    throw new InvalidOperationException(
                        $"Website '{site.Name}' is {site.State}. Start or stop it before migrating.");
                siteWasRunning = site.State == ObjectState.Started;
                if (siteWasRunning)
                    site.Stop();
            }

            foreach (var pair in plan.CopyRoots)
                RunRobocopy(pair.SourcePath, ToStagingPath(plan, stagingRoot, pair.DestinationPath), mirror: true);

            if (Directory.Exists(plan.DestinationRoot))
            {
                if (Directory.EnumerateFileSystemEntries(plan.DestinationRoot).Any())
                    throw new IOException($"The destination folder is no longer empty: {plan.DestinationRoot}");
                Directory.Delete(plan.DestinationRoot);
            }
            Directory.Move(stagingRoot, plan.DestinationRoot);

            using (var manager = new ServerManager())
            {
                var site = FindSite(manager, plan.SiteId, plan.SiteName);
                VerifyPlanUnchanged(plan, GetVirtualDirectories(site));
                EnsureDestinationNotUsed(manager, plan);
                if (site.State != ObjectState.Stopped)
                    throw new InvalidOperationException(
                        $"Website '{site.Name}' changed state during migration. The IIS path switch was not applied.");
                foreach (var migration in plan.Entries)
                {
                    var directory = FindVirtualDirectory(site, migration.ApplicationPath, migration.VirtualDirectoryPath);
                    directory.PhysicalPath = migration.DestinationPath;
                }

                manager.CommitChanges();
                if (siteWasRunning)
                    site.Start();
            }

            return new SiteMigrationResult(plan, siteWasRunning);
        }
        catch (Exception migrationError)
        {
            var recoveryError = TryRestoreOriginalPaths(plan, siteWasRunning);
            var extra = recoveryError.Length > 0
                ? Environment.NewLine + Environment.NewLine + "Automatic IIS recovery also failed: " + recoveryError
                : "";
            var stagedPath = Directory.Exists(stagingRoot)
                ? Environment.NewLine + Environment.NewLine + $"Partial staged copy remains at: {stagingRoot}"
                : Directory.Exists(plan.DestinationRoot)
                    ? Environment.NewLine + Environment.NewLine + $"Copied destination remains at: {plan.DestinationRoot}"
                    : "";
            throw new InvalidOperationException(
                $"Website migration failed. The original content was not deleted.{Environment.NewLine}{migrationError.Message}{extra}{stagedPath}",
                migrationError);
        }
    }

    public SiteMigrationCleanupResult RemoveOriginalContent(IisSiteMigrationPlan plan)
    {
        try
        {
            using var manager = new ServerManager();
            var migratedSite = FindSite(manager, plan.SiteId, plan.SiteName);
            VerifyPlanUnchanged(plan, GetVirtualDirectories(migratedSite), destinationPaths: true);

            var originalRoots = SiteMigrationPathPlanner.GetOutermostSourcePaths(plan.Entries);
            foreach (var otherSite in manager.Sites.Where(site => site.Id != migratedSite.Id))
            foreach (var app in otherSite.Applications)
            foreach (var directory in app.VirtualDirectories)
            {
                string otherPath;
                try
                {
                    otherPath = SiteMigrationPathPlanner.NormalizePhysicalPath(directory.PhysicalPath);
                }
                catch (Exception ex)
                {
                    return new SiteMigrationCleanupResult(
                        false,
                        $"Original folders were kept because MICRON could not verify every IIS physical path: {ex.Message}");
                }

                if (originalRoots.Any(root => SiteMigrationPathPlanner.PathsOverlap(root, otherPath)))
                {
                    return new SiteMigrationCleanupResult(
                        false,
                        $"Original folders were kept because another IIS site ('{otherSite.Name}') references an overlapping path: {otherPath}");
                }
            }

            EnsureNoReparsePoints(plan);
            var removed = new List<string>();
            foreach (var root in originalRoots)
            {
                try
                {
                    if (Directory.Exists(root))
                    {
                        Directory.Delete(root, recursive: true);
                        removed.Add(root);
                    }
                }
                catch (Exception ex)
                {
                    return new SiteMigrationCleanupResult(
                        false,
                        $"Original-folder cleanup stopped after removing {removed.Count} folder(s). " +
                        $"Could not remove '{root}': {ex.Message}" +
                        (removed.Count == 0 ? "" : Environment.NewLine + "Removed: " + string.Join(", ", removed)));
                }
            }

            return new SiteMigrationCleanupResult(
                true,
                removed.Count == 0
                    ? "No original folders remained to remove."
                    : "Removed original folders: " + string.Join(", ", removed));
        }
        catch (Exception ex)
        {
            return new SiteMigrationCleanupResult(false, $"Original folders were kept because cleanup could not be verified: {ex.Message}");
        }
    }

    private static string TryRestoreOriginalPaths(IisSiteMigrationPlan plan, bool siteWasRunning)
    {
        var errors = new List<string>();
        try
        {
            using var manager = new ServerManager();
            var site = FindSite(manager, plan.SiteId, plan.SiteName);
            var changed = false;
            foreach (var migration in plan.Entries)
            {
                var directory = FindVirtualDirectory(site, migration.ApplicationPath, migration.VirtualDirectoryPath);
                var current = SiteMigrationPathPlanner.NormalizePhysicalPath(directory.PhysicalPath);
                if (PathEquals(current, migration.SourcePath))
                    continue;
                if (!PathEquals(current, migration.DestinationPath))
                    throw new InvalidOperationException(
                        $"'{migration.ApplicationPath}/{migration.VirtualDirectoryPath}' now points to an unexpected path ('{current}'); it was not overwritten.");
                directory.PhysicalPath = migration.SourcePath;
                changed = true;
            }

            if (changed)
                manager.CommitChanges();

        }
        catch (Exception ex)
        {
            errors.Add(ex.Message);
        }

        if (siteWasRunning)
        {
            try
            {
                using var manager = new ServerManager();
                var site = FindSite(manager, plan.SiteId, plan.SiteName);
                if (site.State != ObjectState.Started)
                    site.Start();
            }
            catch (Exception ex)
            {
                errors.Add("The site could not be restarted: " + ex.Message);
            }
        }

        return string.Join(Environment.NewLine, errors);
    }

    private static void EnsureNoReparsePoints(IisSiteMigrationPlan plan)
    {
        foreach (var root in SiteMigrationPathPlanner.GetOutermostSourcePaths(plan.Entries))
        {
            var pending = new Stack<string>();
            pending.Push(root);
            while (pending.Count > 0)
            {
                var directory = pending.Pop();
                foreach (var entry in Directory.EnumerateFileSystemEntries(directory))
                {
                    var attributes = File.GetAttributes(entry);
                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                        throw new IOException(
                            $"Migration does not follow junctions or symbolic links. Handle this reparse point manually first: {entry}");
                    if ((attributes & FileAttributes.Directory) != 0)
                        pending.Push(entry);
                }
            }
        }
    }

    private static void EnsureDestinationStillAvailable(string destination)
    {
        if (File.Exists(destination))
            throw new IOException($"The destination path is a file: {destination}");
        if (Directory.Exists(destination) && Directory.EnumerateFileSystemEntries(destination).Any())
            throw new IOException($"The destination folder must still be empty: {destination}");
    }

    private static void RunRobocopy(string source, string destination, bool mirror)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "robocopy.exe",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        startInfo.ArgumentList.Add(source);
        startInfo.ArgumentList.Add(destination);
        startInfo.ArgumentList.Add(mirror ? "/MIR" : "/E");
        startInfo.ArgumentList.Add("/COPY:DATS");
        startInfo.ArgumentList.Add("/DCOPY:DAT");
        startInfo.ArgumentList.Add("/R:2");
        startInfo.ArgumentList.Add("/W:1");
        startInfo.ArgumentList.Add("/XJ");
        startInfo.ArgumentList.Add("/NP");

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Windows could not start robocopy.exe.");
        var outputTask = ReadTailAsync(process.StandardOutput);
        var errorTask = ReadTailAsync(process.StandardError);
        process.WaitForExit();
        var output = outputTask.GetAwaiter().GetResult();
        var error = errorTask.GetAwaiter().GetResult();
        if (process.ExitCode >= 8)
        {
            var details = string.Join(
                Environment.NewLine,
                new[] { output.Trim(), error.Trim() }.Where(text => text.Length > 0));
            throw new IOException(
                $"robocopy failed with exit code {process.ExitCode} while copying '{source}' to '{destination}'." +
                (details.Length == 0 ? "" : Environment.NewLine + details));
        }
    }

    private static async Task<string> ReadTailAsync(StreamReader reader)
    {
        const int maxCharacters = 3000;
        var buffer = new char[1024];
        var tail = new StringBuilder(maxCharacters);
        int read;
        while ((read = await reader.ReadAsync(buffer, 0, buffer.Length)) > 0)
        {
            tail.Append(buffer, 0, read);
            if (tail.Length > maxCharacters)
                tail.Remove(0, tail.Length - maxCharacters);
        }

        return tail.ToString().Trim();
    }

    private static string ToStagingPath(IisSiteMigrationPlan plan, string stagingRoot, string finalPath)
    {
        var relative = Path.GetRelativePath(plan.DestinationRoot, finalPath);
        return relative == "." ? stagingRoot : Path.Combine(stagingRoot, relative);
    }

    private static void VerifyPlanUnchanged(
        IisSiteMigrationPlan plan,
        IReadOnlyList<SiteVirtualDirectory> current,
        bool destinationPaths = false)
    {
        if (current.Count != plan.Entries.Count)
            throw new InvalidOperationException("The site's application or virtual-directory list changed. Refresh IIS and prepare the migration again.");

        foreach (var migration in plan.Entries)
        {
            var directory = current.FirstOrDefault(v =>
                string.Equals(v.ApplicationPath, migration.ApplicationPath, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(v.VirtualDirectoryPath, migration.VirtualDirectoryPath, StringComparison.OrdinalIgnoreCase));
            var expected = destinationPaths ? migration.DestinationPath : migration.SourcePath;
            if (directory is null || !PathEquals(directory.PhysicalPath, expected))
                throw new InvalidOperationException(
                    $"The physical path for '{migration.ApplicationPath}/{migration.VirtualDirectoryPath}' changed. Refresh IIS and prepare the migration again.");
        }
    }

    private static IReadOnlyList<SiteVirtualDirectory> GetVirtualDirectories(Site site) =>
        site.Applications
            .SelectMany(application => application.VirtualDirectories.Select(directory =>
                new SiteVirtualDirectory(application.Path, directory.Path, directory.PhysicalPath)))
            .ToList();

    private static Site FindSite(ServerManager manager, long siteId, string siteName) =>
        manager.Sites.FirstOrDefault(site => site.Id == siteId && string.Equals(site.Name, siteName, StringComparison.OrdinalIgnoreCase))
        ?? throw new InvalidOperationException($"Website '{siteName}' no longer exists.");

    private static VirtualDirectory FindVirtualDirectory(Site site, string applicationPath, string virtualDirectoryPath)
    {
        var application = site.Applications.FirstOrDefault(app =>
            string.Equals(app.Path, applicationPath, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"IIS application '{applicationPath}' no longer exists in '{site.Name}'.");
        return application.VirtualDirectories.FirstOrDefault(directory =>
                   string.Equals(directory.Path, virtualDirectoryPath, StringComparison.OrdinalIgnoreCase))
               ?? throw new InvalidOperationException(
                   $"Virtual directory '{applicationPath}/{virtualDirectoryPath}' no longer exists in '{site.Name}'.");
    }

    private static bool PathEquals(string first, string second) =>
        string.Equals(
            SiteMigrationPathPlanner.NormalizePhysicalPath(first),
            SiteMigrationPathPlanner.NormalizePhysicalPath(second),
            StringComparison.OrdinalIgnoreCase);
}
