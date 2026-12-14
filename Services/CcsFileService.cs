using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>An import or rotation: the PFX checked and opened, ready to become a store file.</summary>
public sealed record CcsFilePreview(
    bool Ok,
    string Error,
    string StorePath,
    string HostName,
    string FileName,
    string Subject,
    string Thumbprint,
    string Expiry,
    bool ReplacesExisting,
    bool AllowReplace,
    byte[] Pfx);

/// <summary>Outcome of a store-file write: what was done, and the record that can undo it.</summary>
public sealed record CcsFileResult(bool Ok, string Error, string Detail, CcsFileBackupRecord? Backup);

/// <summary>
/// A store file about to be renamed or removed. An empty NewName means removal.
/// CertificateInspected is false when the certificate could not be read, so no certificate fields
/// can be shown and CertificateNote says why the change rests on the file name alone.
/// </summary>
public sealed record CcsFileChangePreview(
    bool Ok,
    string Error,
    string StorePath,
    string FileName,
    string NewName,
    string Subject,
    string Thumbprint,
    string Expiry,
    bool CertificateInspected,
    string CertificateNote);

/// <summary>
/// Writes one PFX into the central certificate store for a host name, rotating the file IIS already
/// loads. The previous file is copied to the backup folder first and recorded, so the change can be
/// undone; the write itself is a rename over the target, so IIS never sees a half-written PFX.
///
/// The PFX must carry a private key and an unexpired certificate that covers the host. Nothing here
/// reads a CCS share password: the store folder is written as the current account, and the PFX
/// password is only used to open the file being imported. The bytes are written exactly as supplied,
/// so a store configured with a private-key password needs every file protected by that password;
/// this tool does not read that password and cannot re-encrypt a file.
///
/// A store file can also be renamed to the name its certificate carries, or removed when no CCS
/// binding uses it. Both are recorded the same way, so either can be undone from the backup folder.
/// </summary>
public sealed class CcsFileService
{
    private readonly BackupService _backup;

    public CcsFileService(BackupService? backup = null) => _backup = backup ?? new BackupService();

    /// <summary>Read-only checks and the file bytes, before the operator is asked to confirm.</summary>
    public CcsFilePreview Inspect(
        string pfxPath,
        string host,
        string storePath,
        SecureString? password,
        bool allowReplace = false)
    {
        var cleanHost = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (cleanHost.Length == 0)
            return Fail("Enter the host name the store file serves.");

        if (storePath.Length == 0)
            return Fail("The CCS store folder is not configured.");

        // A host name always yields a file name here; CcsFileNameForHost only returns empty for one.
        var fileName = CcsService.CcsFileNameForHost(cleanHost);
        var target = Path.Combine(storePath, fileName);
        var replacesExisting = File.Exists(target);
        if (replacesExisting && !allowReplace)
        {
            return Fail(
                $"{fileName} already exists in the CCS folder. Manual imports do not overwrite existing files; " +
                "use the confirmed renewal workflow to rotate a certificate.");
        }

        // The same PFX checks a LocalMachine renewal makes, so one file is refused identically by
        // both paths.
        var check = PfxFile.Inspect(pfxPath, cleanHost, password);
        if (!check.Ok)
            return Fail(check.Error);

        check.Certificate?.Dispose();

        return new CcsFilePreview(
            true,
            "",
            storePath,
            cleanHost,
            fileName,
            check.Subject,
            check.Thumbprint,
            check.Expiry,
            replacesExisting,
            allowReplace,
            check.Bytes);
    }

    /// <summary>
    /// Records and copies the current file, then writes the new one. The bytes are written to a
    /// temporary name in the same folder and renamed over the target, so IIS keeps loading the old
    /// file until the replacement is complete.
    /// </summary>
    public CcsFileResult Apply(CcsFilePreview preview)
    {
        if (!preview.Ok)
            return new CcsFileResult(false, preview.Error, "", null);

        var target = Path.Combine(preview.StorePath, preview.FileName);
        var temporary = Path.Combine(preview.StorePath, $".{preview.FileName}.{Guid.NewGuid():N}.tmp");

        try
        {
            var previous = File.Exists(target) ? File.ReadAllBytes(target) : null;
            if (previous is not null && !preview.AllowReplace)
            {
                return new CcsFileResult(
                    false,
                    $"{preview.FileName} appeared in the CCS folder after validation. It was not overwritten; refresh and try again.",
                    "",
                    null);
            }

            var backup = previous is null
                ? null
                : CreateBackup(preview, previous);

            File.WriteAllBytes(temporary, preview.Pfx);
            File.Move(temporary, target, overwrite: preview.AllowReplace);

            if (backup is null)
            {
                try
                {
                    backup = CreateBackup(preview, null);
                }
                catch
                {
                    if (File.Exists(target) && File.ReadAllBytes(target).SequenceEqual(preview.Pfx))
                        File.Delete(target);
                    throw;
                }
            }

            return new CcsFileResult(true, "", $"Wrote {preview.FileName} into {preview.StorePath}.", backup);
        }
        catch (IOException ex) when (!preview.AllowReplace && File.Exists(target))
        {
            return new CcsFileResult(
                false,
                $"{preview.FileName} appeared in the CCS folder while the import was being written. It was not overwritten. {ex.Message}",
                "",
                null);
        }
        catch (Exception ex)
        {
            return new CcsFileResult(false, ex.Message, "", null);
        }
        finally
        {
            TryDelete(temporary);
        }
    }

    /// <summary>
    /// Returns all candidate target filenames for a misaligned store file (preferring names that
    /// a CCS binding already expects and excluding names that already exist on disk).
    /// </summary>
    public (IReadOnlyList<string> Candidates, string Error) GetRenameCandidates(
        CcsCertificateFile file,
        string storePath,
        IReadOnlyList<CcsBindingResolution> rows)
    {
        if (storePath.Length == 0)
            return (Array.Empty<string>(), "The CCS store folder is not configured.");

        var name = (file.FileName ?? "").Trim();
        if (name.Length == 0)
            return (Array.Empty<string>(), "Select a store file first.");

        if (!file.HasNames)
        {
            return (Array.Empty<string>(),
                $"{name}: the certificate could not be inspected (it may need the store's private-key password), " +
                "so the name it should carry is unknown. Rotate the file with a PFX this tool can read instead.");
        }

        var all = file.Names
            .Select(CcsService.CcsFileNameForHost)
            .Where(n => n.Length > 0 && !n.Equals(name, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (all.Count == 0)
            return (Array.Empty<string>(), $"{name} already matches a name in its certificate; nothing to fix.");

        var expected = rows.Select(r => r.ExpectedFile).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var available = all
            .Where(c => !File.Exists(Path.Combine(storePath, c)))
            .OrderByDescending(c => expected.Contains(c))
            .ThenBy(c => c, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (available.Count == 0)
        {
            return (Array.Empty<string>(),
                $"All matching target filename(s) ({string.Join(", ", all)}) already exist in the store, so {name} cannot take them. " +
                "Rotate the existing file instead, or restore it first.");
        }

        if (!File.Exists(Path.Combine(storePath, name)))
            return (Array.Empty<string>(), $"{name} is no longer in the store folder. Refresh IIS and try again.");

        return (available, "");
    }

    /// <summary>
    /// Decides the name a store file should carry: the file name for a DNS name in its certificate,
    /// preferring one a CCS binding on this machine already looks for. Nothing is renamed here.
    /// </summary>
    public CcsFileChangePreview InspectRename(
        CcsCertificateFile file,
        string storePath,
        IReadOnlyList<CcsBindingResolution> rows,
        string? chosenNewName = null)
    {
        var (candidates, error) = GetRenameCandidates(file, storePath, rows);
        if (error.Length > 0)
            return ChangeFail(error);

        var name = (file.FileName ?? "").Trim();
        var newName = !string.IsNullOrWhiteSpace(chosenNewName)
            ? candidates.FirstOrDefault(c => c.Equals(chosenNewName.Trim(), StringComparison.OrdinalIgnoreCase))
              ?? throw new InvalidOperationException($"'{chosenNewName}' is not a valid candidate name for {name}.")
            : candidates[0];

        return new CcsFileChangePreview(
            true, "", storePath, name, newName, file.Subject, file.Thumbprint, file.Expires, true, "");
    }

    /// <summary>
    /// Checks that no CCS binding in the rows read from IIS looks for or resolves to a store file,
    /// before the file is copied to the backup folder and removed. Removal is decided by that name
    /// check alone, so a file whose certificate cannot be read can still go; the preview says why.
    /// </summary>
    public CcsFileChangePreview InspectRemove(
        CcsCertificateFile file,
        string storePath,
        IReadOnlyList<CcsBindingResolution> rows)
    {
        if (storePath.Length == 0)
            return ChangeFail("The CCS store folder is not configured.");

        var name = (file.FileName ?? "").Trim();
        if (name.Length == 0)
            return ChangeFail("Select a store file first.");

        var usedBy = rows.FirstOrDefault(r =>
            string.Equals(r.ExpectedFile, name, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(r.ResolvedFile, name, StringComparison.OrdinalIgnoreCase));

        if (usedBy is not null)
        {
            return ChangeFail(
                $"{name} is used by the binding {usedBy.BindingInformation} ({usedBy.HostName}), so removing it would " +
                "leave that binding without a certificate. Resolve or rotate the file instead.");
        }

        if (!File.Exists(Path.Combine(storePath, name)))
            return ChangeFail($"{name} is no longer in the store folder. Refresh IIS and try again.");

        // A store file that could be opened has a subject and a thumbprint; one that could not has
        // neither. Both are removable on the name alone, but for different reasons, and the
        // confirmation says which.
        var readable = file.Subject.Length > 0 || file.Thumbprint.Length > 0;

        var note = file.HasNames
            ? ""
            : readable
                ? "The certificate was read but carries no DNS names, so it matches no store file name; " +
                  "the file is removed on its name alone."
                : "Contents not inspected: the certificate could not be read (it may need the store's private-key password), " +
                  "so the file is removed on its name alone and its expiry is unknown.";

        return new CcsFileChangePreview(
            true, "", storePath, name, "", file.Subject, file.Thumbprint, file.Expires, readable, note);
    }

    /// <summary>
    /// Writes the file under its certificate's name and then removes the old name, after the file it
    /// came from is recorded. The new name appears only once its bytes are complete.
    /// </summary>
    public CcsFileResult Rename(CcsFileChangePreview preview)
    {
        if (!preview.Ok)
            return new CcsFileResult(false, preview.Error, "", null);

        var source = Path.Combine(preview.StorePath, preview.FileName);
        var target = Path.Combine(preview.StorePath, preview.NewName);
        var temporary = Path.Combine(preview.StorePath, $".{preview.NewName}.{Guid.NewGuid():N}.rename");

        try
        {
            if (!File.Exists(source))
            {
                return new CcsFileResult(
                    false, $"{preview.FileName} is no longer in the store folder; nothing was renamed.", "", null);
            }

            if (File.Exists(target))
            {
                return new CcsFileResult(
                    false, $"{preview.NewName} appeared in the store after the check; nothing was renamed.", "", null);
            }

            var bytes = File.ReadAllBytes(source);

            var backup = _backup.CreateCcsFileBackup(
                preview.StorePath,
                preview.FileName,
                $"before renaming {preview.FileName} to {preview.NewName}",
                preview.Thumbprint,
                preview.Expiry,
                bytes,
                preview.Thumbprint,
                preview.Expiry,
                preview.NewName);

            File.WriteAllBytes(temporary, bytes);
            File.Move(temporary, target, overwrite: false);

            try
            {
                File.Delete(source);
            }
            catch (Exception ex)
            {
                return new CcsFileResult(
                    false,
                    $"{preview.NewName} was written, but {preview.FileName} could not be removed: {ex.Message}. " +
                    "Both files are in the store now; the backup record undoes the rename.",
                    "",
                    backup);
            }

            return new CcsFileResult(
                true,
                "",
                $"Renamed {preview.FileName} to {preview.NewName} in {preview.StorePath}.",
                backup);
        }
        catch (Exception ex)
        {
            return new CcsFileResult(false, ex.Message, "", null);
        }
        finally
        {
            TryDelete(temporary);
        }
    }

    /// <summary>
    /// Records and copies the file, then removes it. The copy is what makes this undoable. Which
    /// bindings use the file is decided by <see cref="InspectRemove"/>; this method reads no binding
    /// rows and never queries IIS.
    /// </summary>
    public CcsFileResult Remove(CcsFileChangePreview preview)
    {
        if (!preview.Ok)
            return new CcsFileResult(false, preview.Error, "", null);

        var target = Path.Combine(preview.StorePath, preview.FileName);

        try
        {
            if (!File.Exists(target))
            {
                return new CcsFileResult(
                    false, $"{preview.FileName} is no longer in the store folder; nothing was removed.", "", null);
            }

            var bytes = File.ReadAllBytes(target);

            var backup = _backup.CreateCcsFileBackup(
                preview.StorePath,
                preview.FileName,
                $"before removing {preview.FileName}",
                preview.Thumbprint,
                preview.Expiry,
                bytes,
                "",
                "");

            File.Delete(target);

            return new CcsFileResult(true, "", $"Removed {preview.FileName} from {preview.StorePath}.", backup);
        }
        catch (Exception ex)
        {
            return new CcsFileResult(false, ex.Message, "", null);
        }
    }

    /// <summary>
    /// Undoes one recorded write. A record with an earlier copy puts that file back, and a rename
    /// record also removes the name it created; a record with no earlier copy removes the file the
    /// write created. The recorded copy is checked before anything is touched, so a missing backup
    /// leaves the store as it is instead of removing the replacement for nothing.
    /// </summary>
    public CcsFileResult Restore(CcsFileBackupRecord record)
    {
        var target = Path.Combine(record.StorePath, record.FileName);
        var copy = record.PreviousBackupPath;
        var temporary = Path.Combine(record.StorePath, $".{record.FileName}.{Guid.NewGuid():N}.restore");

        if (copy.Length > 0 && !File.Exists(copy))
        {
            return new CcsFileResult(
                false,
                $"The recorded copy {Path.GetFileName(copy)} is no longer in the backup folder, " +
                $"so {record.FileName} was not restored.",
                "",
                null);
        }

        try
        {
            // A rename record created a second name; undo that first so the restored name is alone.
            if (record.NewFileName.Length > 0)
            {
                var created = Path.Combine(record.StorePath, record.NewFileName);
                if (File.Exists(created))
                    File.Delete(created);
            }

            if (copy.Length == 0)
            {
                // The write created this file, so undoing the write removes it.
                if (File.Exists(target))
                    File.Delete(target);

                return new CcsFileResult(
                    true, "", $"Removed {record.FileName}: the record has no earlier file to restore.", null);
            }

            File.Copy(copy, temporary, overwrite: true);
            File.Move(temporary, target, overwrite: true);

            return new CcsFileResult(
                true,
                "",
                record.NewFileName.Length > 0
                    ? $"Restored {record.FileName} and removed {record.NewFileName}."
                    : $"Restored {record.FileName} from {Path.GetFileName(copy)}.",
                null);
        }
        catch (Exception ex)
        {
            return new CcsFileResult(false, ex.Message, "", null);
        }
        finally
        {
            TryDelete(temporary);
        }
    }

    /// <summary>
    /// Best effort: an existing store file may be protected by the store's private-key password,
    /// which this tool does not hold. The thumbprint is then recorded as unknown rather than guessed.
    /// </summary>
    private static (string Thumbprint, string Expiry) Describe(byte[]? bytes)
    {
        if (bytes is not { Length: > 0 })
            return ("", "");

        try
        {
            using var certificate = X509CertificateLoader.LoadPkcs12(bytes, null, X509KeyStorageFlags.EphemeralKeySet);
            return (certificate.Thumbprint ?? "", certificate.NotAfter.ToString("yyyy-MM-dd"));
        }

        catch (CryptographicException)
        {
            try
            {
                using var certificate = X509CertificateLoader.LoadCertificate(bytes);
                return (certificate.Thumbprint ?? "", certificate.NotAfter.ToString("yyyy-MM-dd"));
            }
            catch (CryptographicException)
            {
                return ("", "");
            }
        }

    }

    private CcsFileBackupRecord CreateBackup(CcsFilePreview preview, byte[]? previous)
    {
        var (previousThumbprint, previousExpiry) = Describe(previous);
        return _backup.CreateCcsFileBackup(
            preview.StorePath,
            preview.FileName,
            previous is null ? $"before creating {preview.FileName}" : $"before replacing {preview.FileName}",
            previousThumbprint,
            previousExpiry,
            previous,
            preview.Thumbprint,
            preview.Expiry);
    }

    /// <summary>
    /// Best effort: a leftover temporary file is reported by the store inventory, so failing to
    /// delete it here must not turn a completed write into a failed one.
    /// </summary>
    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (Exception)
        {
            // The store inventory shows it.
        }
    }

    private static CcsFilePreview Fail(string error) =>
        new(false, error, "", "", "", "", "", "", false, false, Array.Empty<byte>());

    private static CcsFileChangePreview ChangeFail(string error) =>
        new(false, error, "", "", "", "", "", "", false, "");
}
