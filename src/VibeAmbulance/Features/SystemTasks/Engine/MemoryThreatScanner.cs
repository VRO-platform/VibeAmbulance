using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using VibeAmbulance.Core;
using VibeAmbulance.Features.SystemTasks.Models;

namespace VibeAmbulance.Features.SystemTasks.Engine;

/// <param name="ScannedCount">Processes whose memory was read.</param>
/// <param name="SkippedCount">Processes that Windows protects even from an administrator.</param>
public sealed record MemoryScanReport(IReadOnlyList<ActiveThreatItem> Items, int ScannedCount, int SkippedCount);

/// <summary>
/// Compares running programs with their files on disk and looks for foreign code in memory. Only reads.
/// Executable memory without a file is normal for every program that compiles code while it runs
/// (browsers, Electron, .NET, Java, PowerShell), so it is reported only together with other evidence.
/// shortcut: code patched inside a module with an intact header is not noticed, compare whole sections if that is ever needed.
/// </summary>
public sealed class MemoryThreatScanner
{
    private readonly ThreatKnowledgeBase _knowledgeBase;

    public MemoryThreatScanner(ThreatKnowledgeBase? knowledgeBase = null)
    {
        _knowledgeBase = knowledgeBase ?? new ThreatKnowledgeBase();
    }

    /// <summary>Modules that write machine code into memory themselves: script and byte-code engines, graphics drivers.</summary>
    private static readonly string[] CodeGeneratingModules =
    [
        "coreclr.dll", "clr.dll", "clrjit.dll", "mscorwks.dll", "mscorjit.dll", "mono-", "jvm.dll", "j9jit",
        "v8.dll", "node.dll", "libnode.dll", "chrome.dll", "chrome_elf.dll", "msedge.dll", "msedge_elf.dll", "browser.dll", "libcef.dll",
        "embeddedbrowserwebview.dll", "qt5webenginecore", "qt6webenginecore", "qt5qml", "qt6qml", "xul.dll", "mozjs",
        "chakra.dll", "chakracore.dll", "jscript9.dll", "jscript.dll", "mshtml.dll", "javascriptcore", "webkit",
        "lua51.dll", "luajit", "pypy", "libffi", "pcre2-", "llvm", "libllvm",
        "d3d10warp.dll", "nvwgf2um", "nvd3dum", "nvoglv", "nvopencl", "nvrtc", "atidxx", "amdxx", "amdxc", "atiumd", "amdvlk", "atio6axx", "igd", "igc", "ig9icd", "igxelpicd",
    ];

    /// <summary>Files next to a program that has the V8 engine built into its own .exe (every Electron application).</summary>
    private static readonly string[] EmbeddedEngineFiles = ["v8_context_snapshot.bin", "snapshot_blob.bin", @"resources\app.asar"];

    private static readonly HashSet<string> SelfContainedEngines = new(StringComparer.OrdinalIgnoreCase)
    {
        "node.exe", "bun.exe", "deno.exe", "dart.exe", "dartvm.exe", "java.exe", "javaw.exe"
    };

    private static readonly HashSet<string> ScriptTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe"
    };

    public Task<MemoryScanReport> ScanAllAsync(CancellationToken ct = default)
        => Task.Run(() =>
        {
            var tree = ReadProcessTree();
            var found = new ConcurrentBag<ActiveThreatItem>();
            int scanned = 0, skipped = 0;

            var options = new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount / 2) };
            Parallel.ForEach(tree.Where(p => p.Key > 4), options, process =>
            {
                (int pid, (string name, _)) = process;
                var facts = ProcessInspector.Read(pid);
                if (ToItem(pid, name, facts) is { } verdict) found.Add(verdict);

                if (ScanMemory(pid, name, facts, ct) is { } memory)
                {
                    Interlocked.Increment(ref scanned);
                    foreach (var item in memory) found.Add(item);
                }
                else
                {
                    Interlocked.Increment(ref skipped);
                }
            });

            foreach (var item in ScanParentProcessAnomalies(tree, pid => ProcessInspector.Read(pid).StartTime)) found.Add(item);
            foreach (var item in ScanScriptConnections(tree)) found.Add(item);

            var items = found
                .OrderByDescending(t => t.Level)
                .ThenBy(t => t.ProcessName, StringComparer.CurrentCultureIgnoreCase)
                .ThenBy(t => t.TargetPid)
                .ToList();
            return new MemoryScanReport(items, scanned, skipped);
        }, ct);

    /// <summary>Checks the memory of one process; the list is empty when nothing was found or the process cannot be opened.</summary>
    public IReadOnlyList<ActiveThreatItem> ScanProcessMemory(int pid, string processName, CancellationToken ct = default)
        => pid <= 4 ? [] : ScanMemory(pid, processName, ProcessInspector.Read(pid), ct) ?? [];

    /// <summary>The verdict about the file and the command line is the one shown in the process list.</summary>
    private ActiveThreatItem? ToItem(int pid, string name, ProcessFacts facts)
    {
        if (facts.Path.Length == 0) return null;
        var threat = _knowledgeBase.EvaluateProcess(pid, name, facts.Path, facts.CommandLine, facts.IsElevated, AuthenticodeVerifier.Verify(facts.Path));
        if (!threat.IsThreat) return null;

        var type = threat.MatchedCategory switch
        {
            "MasqueradingSystemProcess" => ActiveThreatType.MasqueradingSystemProcess,
            "DoubleExtensionDeception" => ActiveThreatType.DoubleExtensionDeception,
            "SuspiciousCommandLine" => ActiveThreatType.SuspiciousCommandLine,
            _ => ActiveThreatType.UntrustedFile,
        };
        return new ActiveThreatItem(threat.Level, type, pid, name, threat.Rationale,
            threat.IsDangerous
                ? T("Завершите процесс и проверьте компьютер антивирусом.")
                : T("Если программа вам незнакома, проверьте её файл антивирусом."),
            ProcessStartTime: facts.StartTime);
    }

    /// <summary>Returns null when Windows does not let this program look into the process.</summary>
    private static List<ActiveThreatItem>? ScanMemory(int pid, string name, ProcessFacts facts, CancellationToken ct)
    {
        using var process = ProcessInspector.OpenProcess(QueryInformation | VmRead, false, pid);
        if (process.IsInvalid) return null;

        var items = new List<ActiveThreatItem>();
        ActiveThreatItem Item(ThreatLevel level, ActiveThreatType type, string evidence, string action)
            => new(level, type, pid, name, evidence, action, ProcessStartTime: facts.StartTime);

        if (facts.Path.Length > 0 && CheckMainModule(process, facts) is var (level, evidence))
        {
            items.Add(Item(level, ActiveThreatType.ReplacedMainModule, evidence, level switch
            {
                ThreatLevel.Dangerous => T("Завершите процесс и проверьте компьютер антивирусом."),
                ThreatLevel.Suspicious => T("Перезапустите программу. Если сообщение появится снова, проверьте её файл антивирусом."),
                _ => T("Перезапустите программу, чтобы заработала новая версия."),
            }));
        }

        var (totalKb, containsProgram) = FindForeignCode(process, out var imageBases, ct);
        if (totalKb == 0 || GeneratesCode(process, facts.Path, imageBases)) return items;

        if (containsProgram)
        {
            items.Add(Item(ThreatLevel.Suspicious, ActiveThreatType.InjectedExecutableMemory,
                T($"В памяти есть целая программа, которой не соответствует ни один файл на диске ({totalKb} КБ). Так прячутся вирусы, но так же работают защита от копирования и античиты."),
                T("Если это не игра и не программа с защитой, завершите процесс и проверьте компьютер антивирусом.")));
        }
        else if (facts.Path.Length > 0 && !AuthenticodeVerifier.Verify(facts.Path).IsTrusted)
        {
            items.Add(Item(ThreatLevel.Info, ActiveThreatType.InjectedExecutableMemory,
                T($"Программа без проверенной подписи создаёт код во время работы ({totalKb} КБ). Само по себе это не угроза."),
                T("Ничего делать не нужно, если вы знаете эту программу.")));
        }
        return items;
    }

    /// <summary>
    /// Finds out whether the program in memory is the one from its file. Process hollowing starts a harmless
    /// program and then replaces its main module, so the file on disk and the memory differ.
    /// </summary>
    private static (ThreatLevel Level, string Evidence)? CheckMainModule(SafeProcessHandle process, ProcessFacts facts)
    {
        long imageBase = ReadImageBase(process);
        if (imageBase == 0 || !Query(process, imageBase, out var region)) return null;

        var signature = AuthenticodeVerifier.Verify(facts.Path);
        if (region.State != MemCommit || region.Type != MemImage)
        {
            return (ThreatLevel.Dangerous, T($"На месте программы «{Path.GetFileName(facts.Path)}» в памяти находится другой код, которого нет в её файле. Так работает подмена процесса (process hollowing)."));
        }

        var inMemory = ReadHeader(process, imageBase);
        PeHeader? onDisk = ReadHeaderFromFile(facts.Path);
        string mappedFile = GetMappedFile(process, imageBase);
        bool sameFile = mappedFile.Equals(ProcessInspector.GetPath(process, native: true), StringComparison.OrdinalIgnoreCase);
        return CompareMainModule(inMemory, onDisk, sameFile, signature.IsTrusted, facts.Path, mappedFile);
    }

    /// <param name="sameFile">Windows says that the main module still belongs to the file the process was started from.</param>
    internal static (ThreatLevel Level, string Evidence)? CompareMainModule(
        PeHeader? inMemory, PeHeader? onDisk, bool sameFile, bool isTrusted, string path, string mappedFile)
    {
        if (inMemory is not null && onDisk is not null && inMemory.IsSameProgram(onDisk)) return null;

        if (!sameFile)
        {
            // Windows locks the file of a running program: an update has to rename the old file first, so its name no longer matches.
            return (ThreatLevel.Info, T($"Файл программы обновлён или переименован после запуска: в памяти работает {(mappedFile.Length > 0 ? Path.GetFileName(mappedFile) : T("прежняя версия"))}."));
        }

        if (onDisk is null) return null;
        if (inMemory is null)
        {
            return isTrusted
                ? null
                : (ThreatLevel.Suspicious, T("Программа стёрла в памяти сведения о себе. Так делают и вирусы, и защита от копирования."));
        }

        return (ThreatLevel.Dangerous, T($"Программа в памяти не совпадает со своим файлом {path}: у них разные заголовки. Так работает подмена процесса (process hollowing)."));
    }

    /// <summary>Measures executable memory that does not come from a file and tells whether a whole program lies there.</summary>
    internal static (long TotalKb, bool ContainsProgram) FindForeignCode(SafeProcessHandle process, out List<long> imageBases, CancellationToken ct)
    {
        var foreign = new HashSet<long>();
        long totalBytes = 0;
        imageBases = [];
        long address = 0;
        while (Query(process, address, out var region))
        {
            ct.ThrowIfCancellationRequested();
            if (region.State == MemCommit)
            {
                if (region.Type == MemImage)
                {
                    if (region.AllocationBase == region.BaseAddress) imageBases.Add(region.AllocationBase);
                }
                else if ((region.Protect & AnyExecute) != 0 && (region.Type == MemPrivate || GetMappedFile(process, region.BaseAddress).Length == 0))
                {
                    foreign.Add(region.AllocationBase);
                    totalBytes += region.RegionSize;
                }
            }

            long next = region.BaseAddress + region.RegionSize;
            if (next <= address) break;
            address = next;
        }
        return (totalBytes / 1024, foreign.Any(address => ReadHeader(process, address) is not null));
    }

    private static bool GeneratesCode(SafeProcessHandle process, string path, List<long> imageBases)
    {
        if (SelfContainedEngines.Contains(Path.GetFileName(path))) return true;
        if (Path.GetDirectoryName(path) is { Length: > 0 } folder && EmbeddedEngineFiles.Any(f => File.Exists(Path.Combine(folder, f)))) return true;
        return imageBases.Any(address =>
        {
            string module = Path.GetFileName(GetMappedFile(process, address));
            return CodeGeneratingModules.Any(known => module.StartsWith(known, StringComparison.OrdinalIgnoreCase));
        });
    }

    /// <summary>lsass.exe and services.exe are started only by wininit.exe; another parent means that somebody imitates them.</summary>
    /// <param name="getStartTime">Tells a real parent from a later process that received the same number; null in tests.</param>
    public IReadOnlyList<ActiveThreatItem> ScanParentProcessAnomalies(
        IReadOnlyDictionary<int, (string Name, int ParentPid)> tree, Func<int, DateTime?>? getStartTime = null)
    {
        var items = new List<ActiveThreatItem>();
        foreach (var (pid, (name, parentPid)) in tree)
        {
            if (!name.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase) && !name.Equals("services.exe", StringComparison.OrdinalIgnoreCase)) continue;
            if (!tree.TryGetValue(parentPid, out var parent) || parent.Name.Equals("wininit.exe", StringComparison.OrdinalIgnoreCase)) continue;

            var started = getStartTime?.Invoke(pid);
            if (getStartTime is not null && !(getStartTime(parentPid) <= started)) continue;

            items.Add(new ActiveThreatItem(ThreatLevel.Dangerous, ActiveThreatType.ParentProcessAnomaly, pid, name,
                T($"Системный процесс {name} запущен программой «{parent.Name}» (PID {parentPid}), хотя его запускает только wininit.exe."),
                T("Проверьте компьютер антивирусом. Не завершайте процесс вручную: если он настоящий, Windows перезагрузится."),
                ProcessStartTime: started));
        }
        return items;
    }

    /// <summary>
    /// A command interpreter with an open connection is unusual enough to mention, but installers do it too.
    /// shortcut: IPv4 only, add AF_INET6 when scripts with IPv6 connections have to be listed.
    /// </summary>
    private static List<ActiveThreatItem> ScanScriptConnections(IReadOnlyDictionary<int, (string Name, int ParentPid)> tree)
    {
        var items = new List<ActiveThreatItem>();
        int size = 0;
        uint result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidConnections, 0);
        for (int attempt = 0; attempt < 5 && result == ErrorInsufficientBuffer; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                result = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidConnections, 0);
                if (result != 0) continue;

                int count = Marshal.ReadInt32(buffer);
                for (int i = 0; i < count; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(buffer + 4 + i * Marshal.SizeOf<MIB_TCPROW_OWNER_PID>());
                    var remote = new IPAddress(row.dwRemoteAddr);
                    int pid = (int)row.dwOwningPid;
                    if (row.dwState != TcpEstablished || IPAddress.IsLoopback(remote) || items.Any(t => t.TargetPid == pid)) continue;
                    if (!tree.TryGetValue(pid, out var process) || !ScriptTools.Contains(process.Name)) continue;

                    int port = BinaryPrimitives.ReverseEndianness((ushort)row.dwRemotePort);
                    items.Add(new ActiveThreatItem(ThreatLevel.Info, ActiveThreatType.SuspiciousNetworkOutbound, pid, process.Name,
                        T($"Командная программа Windows обменивается данными с адресом {remote}:{port}."),
                        T("Это нормально, если вы сами запустили скрипт или установку. Иначе выясните, кто запустил этот процесс."),
                        ProcessStartTime: ProcessInspector.Read(pid).StartTime));
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return items;
    }

    #region Reading of processes

    /// <summary>The fields of a PE header that identify one build of a program.</summary>
    internal sealed record PeHeader(uint TimeDateStamp, uint SizeOfImage, uint EntryPoint, bool IsManaged)
    {
        /// <summary>Windows rewrites the entry point of .NET programs while loading them, so it is not compared for them.</summary>
        public bool IsSameProgram(PeHeader other)
            => TimeDateStamp == other.TimeDateStamp &&
               (IsManaged || other.IsManaged || (SizeOfImage == other.SizeOfImage && EntryPoint == other.EntryPoint));

        public static PeHeader? Parse(ReadOnlySpan<byte> data)
        {
            if (data.Length < 0x40 || data[0] != 'M' || data[1] != 'Z') return null;
            int pe = BinaryPrimitives.ReadInt32LittleEndian(data[0x3C..]);
            const int optionalHeader = 24, bytesNeeded = optionalHeader + 240;
            if (pe < 0x40 || pe > data.Length - bytesNeeded || !data.Slice(pe, 4).SequenceEqual("PE\0\0"u8)) return null;

            var header = data[pe..];
            ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(header[optionalHeader..]);
            if (magic is not (0x10B or 0x20B)) return null;
            // The table of directories starts 16 bytes later in 64-bit files; entry 14 describes the .NET part.
            int clrDirectory = optionalHeader + (magic == 0x20B ? 112 : 96) + 14 * 8;
            return new PeHeader(
                BinaryPrimitives.ReadUInt32LittleEndian(header[8..]),
                BinaryPrimitives.ReadUInt32LittleEndian(header[(optionalHeader + 56)..]),
                BinaryPrimitives.ReadUInt32LittleEndian(header[(optionalHeader + 16)..]),
                BinaryPrimitives.ReadUInt32LittleEndian(header[clrDirectory..]) != 0);
        }
    }

    private static PeHeader? ReadHeader(SafeProcessHandle process, long address)
    {
        var buffer = new byte[4096];
        return ReadProcessMemory(process, (IntPtr)address, buffer, buffer.Length, out nint read) ? PeHeader.Parse(buffer.AsSpan(0, (int)read)) : null;
    }

    private static PeHeader? ReadHeaderFromFile(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[4096];
            return PeHeader.Parse(buffer.AsSpan(0, file.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Reads PEB.ImageBaseAddress; 0 for kernel processes, which have no PEB.</summary>
    private static long ReadImageBase(SafeProcessHandle process)
    {
        const int basicInformation = 0, basicInformationSize = 48, pebOffset = 8, imageBaseOffset = 0x10;
        IntPtr information = Marshal.AllocHGlobal(basicInformationSize);
        try
        {
            if (ProcessInspector.NtQueryInformationProcess(process, basicInformation, information, basicInformationSize, out _) != 0) return 0;
            long peb = Marshal.ReadInt64(information, pebOffset);
            var buffer = new byte[8];
            return peb != 0 && ReadProcessMemory(process, (IntPtr)(peb + imageBaseOffset), buffer, buffer.Length, out _)
                ? BinaryPrimitives.ReadInt64LittleEndian(buffer)
                : 0;
        }
        finally
        {
            Marshal.FreeHGlobal(information);
        }
    }

    private static string GetMappedFile(SafeProcessHandle process, long address)
    {
        var name = new StringBuilder(1024);
        return GetMappedFileName(process, (IntPtr)address, name, name.Capacity) > 0 ? name.ToString() : "";
    }

    private static bool Query(SafeProcessHandle process, long address, out MEMORY_BASIC_INFORMATION region)
        => VirtualQueryEx(process, (IntPtr)address, out region, Marshal.SizeOf<MEMORY_BASIC_INFORMATION>()) != 0;

    private static Dictionary<int, (string Name, int ParentPid)> ReadProcessTree()
    {
        var tree = new Dictionary<int, (string, int)>();
        using var snapshot = CreateToolhelp32Snapshot(SnapProcess, 0);
        if (snapshot.IsInvalid) return tree;

        var entry = new PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32>() };
        for (bool more = Process32First(snapshot, ref entry); more; more = Process32Next(snapshot, ref entry))
        {
            tree[(int)entry.th32ProcessID] = (entry.szExeFile, (int)entry.th32ParentProcessID);
        }
        return tree;
    }

    #endregion

    #region Windows API

    private const uint QueryInformation = 0x0400;
    private const uint VmRead = 0x0010;
    private const uint MemCommit = 0x1000;
    private const uint MemPrivate = 0x20000;
    private const uint MemImage = 0x1000000;
    private const uint AnyExecute = 0xF0;
    private const uint SnapProcess = 0x00000002;
    private const int AfInet = 2;
    private const int TcpTableOwnerPidConnections = 4;
    private const uint TcpEstablished = 5;
    private const uint ErrorInsufficientBuffer = 122;

    // The 64-bit layout: the program is published only as win-x64 (README.md).
    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public long BaseAddress;
        public long AllocationBase;
        public uint AllocationProtect;
        public uint PartitionId;
        public long RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
        public uint Alignment;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint VirtualQueryEx(SafeProcessHandle process, IntPtr address, out MEMORY_BASIC_INFORMATION information, nint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(SafeProcessHandle process, IntPtr address, [Out] byte[] buffer, nint size, out nint read);

    [DllImport("kernel32.dll", EntryPoint = "K32GetMappedFileNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int GetMappedFileName(SafeProcessHandle process, IntPtr address, StringBuilder name, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags, uint pid);

    [DllImport("kernel32.dll", EntryPoint = "Process32FirstW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32First(SafeFileHandle snapshot, ref PROCESSENTRY32 entry);

    [DllImport("kernel32.dll", EntryPoint = "Process32NextW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32Next(SafeFileHandle snapshot, ref PROCESSENTRY32 entry);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);

    #endregion
}
