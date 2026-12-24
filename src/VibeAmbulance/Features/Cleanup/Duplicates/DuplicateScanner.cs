using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup.Engine;

namespace VibeAmbulance.Features.Cleanup.Duplicates;

public sealed record DuplicateScanProgress(
    string CurrentPath,
    string CurrentPhase,
    int ItemsProcessed,
    int TotalItems);

public sealed record DuplicateFileEntry(
    string Path,
    long SizeBytes,
    DateTime LastModifiedUtc,
    string? QuickHash = null,
    string? FullHash = null,
    bool IsSelected = false)
{
    public string FormattedSize => ByteSize.Format(SizeBytes);
    public string FileName => System.IO.Path.GetFileName(Path);
    public string Directory => System.IO.Path.GetDirectoryName(Path) ?? string.Empty;
    public CleanupItem ToCleanupItem() => new(Path, SizeBytes, IsDirectory: false, IsSelected: IsSelected);
}

public sealed record DuplicateGroup(
    string Hash,
    long FileSizeBytes,
    IReadOnlyList<DuplicateFileEntry> Files)
{
    public string FormattedFileSize => ByteSize.Format(FileSizeBytes);
    public long TotalWastedBytes => FileSizeBytes * Math.Max(0, Files.Count - 1);
    public string FormattedWastedBytes => ByteSize.Format(TotalWastedBytes);
}

public sealed record VersionCandidateEntry(
    string Path,
    long SizeBytes,
    DateTime LastModifiedUtc,
    string VersionToken,
    bool IsNewest,
    bool IsSelected = false)
{
    public string FormattedSize => ByteSize.Format(SizeBytes);
    public string FileName => System.IO.Path.GetFileName(Path);
    public CleanupItem ToCleanupItem() => new(Path, SizeBytes, IsDirectory: false, IsSelected: IsSelected);
}

public sealed record VersionGroup(
    string BaseName,
    string Extension,
    string Directory,
    IReadOnlyList<VersionCandidateEntry> Versions)
{
    public VersionCandidateEntry Newest => Versions.First(v => v.IsNewest);
    public IEnumerable<VersionCandidateEntry> OlderVersions => Versions.Where(v => !v.IsNewest);
    public long PotentialSavingsBytes => OlderVersions.Sum(v => v.SizeBytes);
    public string FormattedPotentialSavings => ByteSize.Format(PotentialSavingsBytes);
}

public sealed partial class DuplicateScanner
{
    private const int QuickHashBytesLength = 4096;

    [GeneratedRegex(@"^(?<base>.+?)(?:[\s._-]*(?:(?:v|ver|version|rev|build)[\s._-]*(?<ver>\d+(?:[._]\d+)*)|(?<ver2>\d+(?:[._]\d+)+))|\s*\((?<copy>\d+)\)|\s*-\s*(?:copy|копия)(?:\s*\((?<copy2>\d+)\))?|[._-](?:copy|копия|bak|backup|old)(?<copy3>\d+)?|[._-](?<year>(?:19|20)\d{2}(?:[-._]\d{2}[-._]\d{2})?))$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VersionPatternRegex();

    /// <summary>
    /// Exact duplicate search using 3-pass fast pipeline:
    /// Pass 1: Group by file size in bytes (skip unique sizes).
    /// Pass 2: Group by 4KB prefix hash for candidates with identical size.
    /// Pass 3: Group by full SHA-256 hash for prefix matches.
    /// </summary>
    public async Task<IReadOnlyList<DuplicateGroup>> FindExactDuplicatesAsync(
        IEnumerable<string> directories,
        CleanupContext ctx,
        IProgress<DuplicateScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(directories);
        ArgumentNullException.ThrowIfNull(ctx);

        var candidateFiles = new List<FileInfo>();

        // Collect all non-zero length files
        await Task.Run(() =>
        {
            foreach (var dir in directories)
            {
                ct.ThrowIfCancellationRequested();
                if (!Directory.Exists(dir)) continue;

                CollectFilesRecursively(dir, ctx, candidateFiles, ct);
            }

            // Overlapping folders in the list must not make a file a "copy" of itself.
            candidateFiles = candidateFiles.DistinctBy(f => f.FullName, StringComparer.OrdinalIgnoreCase).ToList();
        }, ct).ConfigureAwait(false);

        if (candidateFiles.Count < 2) return Array.Empty<DuplicateGroup>();

        // PASS 1: Group by exact size in bytes
        progress?.Report(new DuplicateScanProgress("", T("Проход 1/3: Группировка по точному размеру"), 0, candidateFiles.Count));

        var sizeGroups = candidateFiles
            .GroupBy(f => f.Length)
            .Where(g => g.Key > 0 && g.Count() >= 2)
            .ToList();

        var pass2Candidates = new List<DuplicateFileEntry>();
        int totalToReadQuick = sizeGroups.Sum(g => g.Count());
        int processedQuick = 0;

        // PASS 2: 4KB quick prefix hash
        await Task.Run(() =>
        {
            foreach (var group in sizeGroups)
            {
                ct.ThrowIfCancellationRequested();
                foreach (var file in group)
                {
                    ct.ThrowIfCancellationRequested();
                    processedQuick++;

                    string? quickHash = ComputeQuickHash(file.FullName, QuickHashBytesLength);
                    if (quickHash != null)
                    {
                        pass2Candidates.Add(new DuplicateFileEntry(
                            file.FullName,
                            file.Length,
                            file.LastWriteTimeUtc,
                            QuickHash: quickHash));
                    }

                    if (processedQuick % 100 == 0 || processedQuick == totalToReadQuick)
                    {
                        progress?.Report(new DuplicateScanProgress(
                            file.FullName,
                            T("Проход 2/3: Проверка первых 4 КБ"),
                            processedQuick,
                            totalToReadQuick));
                    }
                }
            }
        }, ct).ConfigureAwait(false);

        // Group by (Size, QuickHash)
        var quickGroups = pass2Candidates
            .GroupBy(f => (f.SizeBytes, f.QuickHash))
            .Where(g => g.Count() >= 2)
            .ToList();

        // PASS 3: Full SHA-256 hash for matches
        var duplicateGroups = new List<DuplicateGroup>();
        int totalFull = quickGroups.Sum(g => g.Count());
        int processedFull = 0;

        await Task.Run(() =>
        {
            foreach (var group in quickGroups)
            {
                ct.ThrowIfCancellationRequested();

                var fullHashEntries = new List<DuplicateFileEntry>();
                foreach (var entry in group)
                {
                    ct.ThrowIfCancellationRequested();
                    processedFull++;

                    // If file is 4KB or less, quick hash is already full hash!
                    string? fullHash;
                    if (entry.SizeBytes <= QuickHashBytesLength && entry.QuickHash != null)
                    {
                        fullHash = entry.QuickHash;
                    }
                    else
                    {
                        fullHash = ComputeFullSha256(entry.Path, ct);
                    }

                    if (fullHash != null)
                    {
                        fullHashEntries.Add(entry with { FullHash = fullHash });
                    }

                    if (processedFull % 50 == 0 || processedFull == totalFull)
                    {
                        progress?.Report(new DuplicateScanProgress(
                            entry.Path,
                            T("Проход 3/3: Вычисление полного хэша SHA-256"),
                            processedFull,
                            totalFull));
                    }
                }

                // Final grouping by FullHash
                foreach (var finalGroup in fullHashEntries.GroupBy(e => e.FullHash))
                {
                    if (finalGroup.Key == null || finalGroup.Count() < 2) continue;

                    // Order by LastModifiedUtc (oldest first, so older can be kept and newest/duplicates flagged).
                    // One file seen through two paths (SUBST drive, hard link) is not a copy: deleting "one of them"
                    // would destroy the file or free nothing.
                    var orderedFiles = finalGroup
                        .OrderBy(f => f.LastModifiedUtc)
                        .DistinctBy(f => FileId(f.Path) ?? f.Path)
                        .Select((f, index) => f with { IsSelected = (index > 0) }) // select copies by default, keep original
                        .ToList();

                    if (orderedFiles.Count < 2) continue;

                    duplicateGroups.Add(new DuplicateGroup(
                        finalGroup.Key,
                        orderedFiles[0].SizeBytes,
                        orderedFiles));
                }
            }
        }, ct).ConfigureAwait(false);

        return duplicateGroups.OrderByDescending(g => g.TotalWastedBytes).ToList();
    }

    /// <summary>
    /// Detects files with same base name or similar version/revision pattern (e.g. setup_v1.exe, setup_v2.exe, report (1).docx, archive_2025.zip)
    /// but differing in date or size. Nothing is ticked: report_2024 and report_2025 may be two different documents.
    /// </summary>
    public async Task<IReadOnlyList<VersionGroup>> FindVersionCandidatesAsync(
        IEnumerable<string> directories,
        CleanupContext ctx,
        IProgress<DuplicateScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(directories);
        ArgumentNullException.ThrowIfNull(ctx);

        var candidateFiles = new List<FileInfo>();

        await Task.Run(() =>
        {
            foreach (var dir in directories)
            {
                ct.ThrowIfCancellationRequested();
                if (!Directory.Exists(dir)) continue;

                CollectFilesRecursively(dir, ctx, candidateFiles, ct);
            }

            // Overlapping folders in the list must not make a file a "copy" of itself.
            candidateFiles = candidateFiles.DistinctBy(f => f.FullName, StringComparer.OrdinalIgnoreCase).ToList();
        }, ct).ConfigureAwait(false);

        if (candidateFiles.Count < 2) return Array.Empty<VersionGroup>();

        var versionGroups = new List<VersionGroup>();

        await Task.Run(() =>
        {
            // Group files by (Directory, ExtractedBaseName, Extension)
            var parsed = new List<(FileInfo File, string BaseName, string Extension, string Token)>();

            foreach (var f in candidateFiles)
            {
                var (baseName, token) = ExtractBaseNameAndToken(f.Name);
                parsed.Add((f, baseName, f.Extension, token));
            }

            var grouped = parsed
                .GroupBy(p => (
                    Dir: p.File.DirectoryName ?? string.Empty,
                    Base: p.BaseName.ToLowerInvariant(),
                    Ext: p.Extension.ToLowerInvariant()))
                .Where(g => g.Count() >= 2);

            foreach (var group in grouped)
            {
                // Files must differ in size, timestamp, or token to be genuine version variations
                var filesInGroup = group.ToList();
                bool hasVariations = filesInGroup.Select(f => f.File.Length).Distinct().Count() > 1 ||
                                    filesInGroup.Select(f => f.Token).Distinct().Count() > 1 ||
                                    filesInGroup.Select(f => f.File.LastWriteTimeUtc.Date).Distinct().Count() > 1;

                if (!hasVariations) continue;

                // Sort by LastWriteTimeUtc descending (newest first)
                var sorted = filesInGroup.OrderByDescending(f => f.File.LastWriteTimeUtc).ToList();

                var versionEntries = new List<VersionCandidateEntry>();
                for (int i = 0; i < sorted.Count; i++)
                {
                    bool isNewest = (i == 0);
                    versionEntries.Add(new VersionCandidateEntry(
                        sorted[i].File.FullName,
                        sorted[i].File.Length,
                        sorted[i].File.LastWriteTimeUtc,
                        sorted[i].Token,
                        IsNewest: isNewest));
                }

                var first = sorted[0];
                versionGroups.Add(new VersionGroup(
                    first.BaseName,
                    first.Extension,
                    first.File.DirectoryName ?? string.Empty,
                    versionEntries));
            }
        }, ct).ConfigureAwait(false);

        return versionGroups.OrderByDescending(g => g.PotentialSavingsBytes).ToList();
    }

    public static (string BaseName, string VersionToken) ExtractBaseNameAndToken(string fileName)
    {
        string nameWithoutExt = Path.GetFileNameWithoutExtension(fileName);
        var match = VersionPatternRegex().Match(nameWithoutExt);

        if (match.Success)
        {
            string basePart = match.Groups["base"].Value.TrimEnd(' ', '_', '-', '.');
            string ver = match.Groups["ver"].Value;
            string ver2 = match.Groups["ver2"].Value;
            string copy = match.Groups["copy"].Value;
            string copy2 = match.Groups["copy2"].Value;
            string copy3 = match.Groups["copy3"].Value;
            string year = match.Groups["year"].Value;

            string token = !string.IsNullOrEmpty(ver) ? $"v{ver}" :
                           !string.IsNullOrEmpty(ver2) ? ver2 :
                           !string.IsNullOrEmpty(copy) ? $"({copy})" :
                           !string.IsNullOrEmpty(copy2) ? $"Copy {copy2}" :
                           !string.IsNullOrEmpty(copy3) ? $"Copy {copy3}" :
                           !string.IsNullOrEmpty(year) ? year :
                           match.Value.Trim(' ', '_', '-', '.');

            if (!string.IsNullOrEmpty(basePart))
            {
                return (basePart, token);
            }
        }

        return (nameWithoutExt, "original");
    }

    /// <summary>
    /// Deletes the ticked copies. Pass ALL files of the groups, not only the ticked ones: right before the deletion
    /// the engine checks that every group keeps at least one existing copy, and refuses to delete the last one.
    /// </summary>
    public static Task<CleanupResult> DeleteSelectedDuplicatesAsync(
        IEnumerable<DuplicateFileEntry> files,
        CleanupContext ctx,
        IProgress<CleanupProgress>? progress = null,
        CancellationToken ct = default,
        bool sendToRecycleBin = false)
        => DeleteKeepingOneAsync(
            files.GroupBy(f => f.FullHash ?? f.QuickHash ?? f.Path)
                .Select(g => g.Select(f => (f.ToCleanupItem(), f.LastModifiedUtc)).ToList()),
            sameContent: true, ctx, progress, ct, sendToRecycleBin);

    /// <inheritdoc cref="DeleteSelectedDuplicatesAsync"/>
    public static Task<CleanupResult> DeleteSelectedVersionsAsync(
        IEnumerable<VersionCandidateEntry> files,
        CleanupContext ctx,
        IProgress<CleanupProgress>? progress = null,
        CancellationToken ct = default,
        bool sendToRecycleBin = false)
        => DeleteKeepingOneAsync(
            files.GroupBy(f => (Path.GetDirectoryName(f.Path) + "|" + ExtractBaseNameAndToken(f.FileName).BaseName + Path.GetExtension(f.Path)).ToLowerInvariant())
                .Select(g => g.Select(f => (f.ToCleanupItem(), f.LastModifiedUtc)).ToList()),
            sameContent: false, ctx, progress, ct, sendToRecycleBin);

    /// <param name="sameContent">The kept file must still be the same copy; for versions it only has to exist.</param>
    private static async Task<CleanupResult> DeleteKeepingOneAsync(
        IEnumerable<List<(CleanupItem Item, DateTime ModifiedUtc)>> groups,
        bool sameContent,
        CleanupContext ctx,
        IProgress<CleanupProgress>? progress,
        CancellationToken ct,
        bool sendToRecycleBin)
    {
        var result = new CleanupResult();
        var work = groups.Where(g => g.Any(f => f.Item.IsSelected)).ToList();
        int total = work.Sum(g => g.Count(f => f.Item.IsSelected));
        int processed = 0;

        foreach (var group in work)
        {
            if (ct.IsCancellationRequested)
            {
                result.WasCancelled = true;
                break;
            }

            // Checked group by group, just before deleting it: a long run may start minutes after the search.
            var unchanged = group.Where(f => IsUnchanged(f.Item, f.ModifiedUtc)).ToList();
            var toDelete = unchanged.Where(f => f.Item.IsSelected).Select(f => f.Item).ToList();
            foreach (var f in group.Where(f => f.Item.IsSelected && File.Exists(f.Item.Path) && !unchanged.Contains(f)))
                result.Skip(T("изменились после поиска"), T($"{f.Item.Path}: файл изменился после поиска, он оставлен на месте"));

            var keepers = (sameContent ? unchanged : group.Where(f => File.Exists(f.Item.Path))).Where(f => !f.Item.IsSelected);
            if (toDelete.Count > 0 && !keepers.Any())
            {
                result.Skip(T("последняя копия в группе"), T($"{toDelete[0].Path}: это последняя копия, она оставлена на месте"));
                toDelete.RemoveAt(0);
            }

            try
            {
                if (toDelete.Count > 0)
                    result.Add(await SafeDeleter.DeleteItemsAsync(toDelete, ctx, null, ct, sendToRecycleBin).ConfigureAwait(false));
            }
            catch (OperationCanceledException)
            {
                result.WasCancelled = true;
                break;
            }

            processed += group.Count(f => f.Item.IsSelected);
            progress?.Report(new CleanupProgress(group[0].Item.Path, processed, total, result.FreedBytes + result.RecycledBytes));
        }

        return result;
    }

    private static bool IsUnchanged(CleanupItem item, DateTime modifiedUtc)
    {
        var file = new FileInfo(item.Path);
        return file.Exists && file.Length == item.SizeBytes && file.LastWriteTimeUtc == modifiedUtc;
    }

    /// <summary>Copies inside projects and program folders are needed there; only personal files are compared.</summary>
    private static bool IsSkippedFolder(DirectoryInfo dir) =>
        dir.Name.StartsWith('.') ||
        LargeFilesScanner.SystemFoldersToSkip.Contains(dir.Name) ||
        dir.Name.Equals("node_modules", StringComparison.OrdinalIgnoreCase) ||
        Path.Exists(Path.Combine(dir.FullName, ".git")) ||
        File.Exists(Path.Combine(dir.FullName, "pyvenv.cfg"));

    private static void CollectFilesRecursively(string dirPath, CleanupContext ctx, List<FileInfo> collected, CancellationToken ct)
    {
        var stack = new Stack<string>();
        stack.Push(dirPath);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var current = stack.Pop();

            DirectoryInfo dirInfo;
            try
            {
                dirInfo = new DirectoryInfo(current);
                if (!dirInfo.Exists) continue;
                if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            if (ctx.IsExcluded(current)) continue;

            try
            {
                foreach (var f in dirInfo.EnumerateFiles("*", SearchOption.TopDirectoryOnly))
                {
                    ct.ThrowIfCancellationRequested();
                    if (SafeDeleter.IsProtectedPath(f.FullName) || ctx.IsExcluded(f.FullName)) continue;
                    try
                    {
                        var attrs = f.Attributes;
                        if (attrs.HasFlag(FileAttributes.ReparsePoint) || attrs.HasFlag(FileAttributes.Offline))
                            continue;
                        if (f.Length > 0) collected.Add(f);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

            try
            {
                foreach (var sub in dirInfo.EnumerateDirectories("*", SearchOption.TopDirectoryOnly))
                {
                    if (sub.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                    if (IsSkippedFolder(sub) || ctx.IsExcluded(sub.FullName)) continue;
                    stack.Push(sub.FullName);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private static string? ComputeQuickHash(string filePath, int bytesToRead)
    {
        try
        {
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] buffer = new byte[bytesToRead];
            int totalRead = 0;
            while (totalRead < bytesToRead)
            {
                int read = stream.Read(buffer, totalRead, bytesToRead - totalRead);
                if (read <= 0) break;
                totalRead += read;
            }
            if (totalRead <= 0) return null;

            byte[] hash = SHA256.HashData(buffer.AsSpan(0, totalRead));
            return Convert.ToHexString(hash);
        }
        catch
        {
            return null;
        }
    }

    private static string? ComputeFullSha256(string filePath, CancellationToken ct)
    {
        try
        {
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.SequentialScan);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[1 << 20];
            int read;
            while ((read = stream.Read(buffer)) > 0)
            {
                ct.ThrowIfCancellationRequested();
                sha.AppendData(buffer, 0, read);
            }
            return Convert.ToHexString(sha.GetHashAndReset());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    #region File identity

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out BY_HANDLE_FILE_INFORMATION info);

    /// <summary>The same for all paths of one physical file; null when it cannot be read.</summary>
    private static string? FileId(string path)
    {
        try
        {
            using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return GetFileInformationByHandle(handle, out var i) ? $"{i.VolumeSerialNumber:X}:{i.FileIndexHigh:X}:{i.FileIndexLow:X}" : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    #endregion
}
