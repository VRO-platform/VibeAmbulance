using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.SystemTasks.Engine;

/// <summary>
/// Reads and switches Windows scheduled tasks through the Task Scheduler COM API,
/// which returns the same data on every Windows language (the output of schtasks.exe is translated).
/// </summary>
public sealed class TaskSchedulerManager
{
    private const int IncludeHiddenTasks = 1;
    private const int ExecAction = 0;
    private const int ComHandlerAction = 5;

    // Exact paths only: a search by words also caught useful tasks such as DiskDiagnosticResolver.
    private static readonly HashSet<string> TelemetryTasks = new(StringComparer.OrdinalIgnoreCase)
    {
        @"\Microsoft\Windows\Application Experience\AitAgent",
        @"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
        @"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser Exp",
        @"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
        @"\Microsoft\Windows\Autochk\Proxy",
        @"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
        @"\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask",
        @"\Microsoft\Windows\Customer Experience Improvement Program\Uploader",
        @"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
        @"\Microsoft\Windows\Device Information\Device",
        @"\Microsoft\Windows\Device Information\Device User",
        @"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
        @"\Microsoft\Windows\Feedback\Siuf\DmClient",
        @"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload",
        @"\Microsoft\Windows\Flighting\FeatureConfig\UsageDataFlushing",
        @"\Microsoft\Windows\Flighting\FeatureConfig\UsageDataReporting",
        @"\Microsoft\Windows\PI\Sqm-Tasks",
        @"\Microsoft\Office\OfficeTelemetryAgentFallBack",
        @"\Microsoft\Office\OfficeTelemetryAgentFallBack2016",
        @"\Microsoft\Office\OfficeTelemetryAgentLogOn",
        @"\Microsoft\Office\OfficeTelemetryAgentLogOn2016",
    };

    /// <param name="action">Not needed any more: compattelrunner.exe also runs the app backup task, so only the path decides.</param>
    public static bool IsTelemetryTask(string taskName, string action = "")
        => TelemetryTasks.Contains(taskName.StartsWith('\\') ? taskName : "\\" + taskName);

    public static bool IsValidTaskName(string? taskName)
        => !string.IsNullOrWhiteSpace(taskName) && taskName.Length <= 512 &&
           !taskName.Contains('"') && !taskName.Any(char.IsControl);

    public Task<IReadOnlyList<ScheduledTaskInfoItem>> GetScheduledTasksAsync(CancellationToken ct = default)
        => Task.Run<IReadOnlyList<ScheduledTaskInfoItem>>(() =>
        {
            var tasks = new List<ScheduledTaskInfoItem>();
            try
            {
                ReadFolder(Connect().GetFolder("\\"), tasks, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                FileLogger.Default.Error(T($"[TaskScheduler] Не удалось прочитать планировщик: {ex.Message}"));
            }

            return tasks.OrderByDescending(t => t.IsTelemetryTask).ThenBy(t => t.TaskName, StringComparer.CurrentCultureIgnoreCase).ToList();
        }, ct);

    /// <summary>Returns true only when Windows itself reports the new state afterwards.</summary>
    public Task<bool> SetTaskEnabledAsync(string taskName, bool enable, CancellationToken ct = default)
    {
        if (!IsValidTaskName(taskName))
        {
            FileLogger.Default.Warning(T($"[TaskScheduler] Отклонено недопустимое имя задачи: '{taskName}'"));
            return Task.FromResult(false);
        }

        return Task.Run(() =>
        {
            string path = taskName.StartsWith('\\') ? taskName : "\\" + taskName;
            try
            {
                dynamic root = Connect().GetFolder("\\");
                dynamic task = root.GetTask(path);
                task.Enabled = enable;

                bool changed = (bool)root.GetTask(path).Enabled == enable;
                if (changed) FileLogger.Default.Info(T($"[TaskScheduler] Задача '{path}' {(enable ? T("включена") : T("отключена"))}"));
                else FileLogger.Default.Warning(T($"[TaskScheduler] Windows не сохранила новое состояние задачи '{path}'"));
                return changed;
            }
            catch (Exception ex)
            {
                FileLogger.Default.Warning(T($"[TaskScheduler] Не удалось изменить задачу '{path}': {ex.Message}"));
                return false;
            }
        }, ct);
    }

    private static dynamic Connect()
    {
        var type = Type.GetTypeFromProgID("Schedule.Service", throwOnError: true)!;
        dynamic service = Activator.CreateInstance(type)!;
        service.Connect();
        return service;
    }

    private static void ReadFolder(dynamic folder, List<ScheduledTaskInfoItem> result, CancellationToken ct)
    {
        dynamic tasks = folder.GetTasks(IncludeHiddenTasks);
        int taskCount = tasks.Count;
        for (int i = 1; i <= taskCount; i++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                result.Add(ReadTask(tasks.Item[i]));
            }
            catch (Exception ex)
            {
                FileLogger.Default.Warning(T($"[TaskScheduler] Пропущена нечитаемая задача: {ex.Message}"));
            }
        }

        dynamic folders = folder.GetFolders(0);
        int folderCount = folders.Count;
        for (int i = 1; i <= folderCount; i++)
        {
            ReadFolder(folders.Item[i], result, ct);
        }
    }

    private static ScheduledTaskInfoItem ReadTask(dynamic task)
    {
        string path = task.Path;
        bool enabled = task.Enabled;
        int state = (int)task.State;
        DateTime nextRun = task.NextRunTime;

        string author = "", action = "";
        try
        {
            dynamic definition = task.Definition;
            author = ResolveIndirectString((string?)definition.RegistrationInfo.Author);
            action = DescribeActions(definition.Actions);
        }
        catch (Exception ex)
        {
            // The name and the state are already known, so the task still belongs in the list.
            FileLogger.Default.Warning(T($"[TaskScheduler] Неполные сведения о задаче '{path}': {ex.Message}"));
        }

        return new ScheduledTaskInfoItem(
            path,
            !enabled ? T("Отключена") : state switch { 2 => T("В очереди"), 3 => T("Готова"), 4 => T("Выполняется"), _ => T("Неизвестно") },
            enabled,
            // The scheduler reports "never" as a date in 1899.
            !enabled || nextRun.Year < 1900 ? "—" : nextRun.ToString("dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture),
            action,
            author,
            IsTelemetryTask(path));
    }

    private static string DescribeActions(dynamic actions)
    {
        var parts = new List<string>();
        int count = actions.Count;
        for (int i = 1; i <= count; i++)
        {
            dynamic action = actions.Item[i];
            int type = (int)action.Type;
            parts.Add(type switch
            {
                ExecAction => $"{(string?)action.Path} {(string?)action.Arguments}".Trim(),
                ComHandlerAction => T($"Компонент Windows {(string?)action.ClassId}"),
                _ => T("Другое действие"),
            });
        }
        return string.Join("; ", parts);
    }

    /// <summary>Authors of system tasks are stored as "$(@%SystemRoot%\system32\file.dll,-100)".</summary>
    private static string ResolveIndirectString(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        if (!text.StartsWith("$(@", StringComparison.Ordinal) || !text.EndsWith(')')) return EncodingSanitizer.Sanitize(text);
        var buffer = new StringBuilder(512);
        return SHLoadIndirectString(text[2..^1], buffer, buffer.Capacity, IntPtr.Zero) == 0 ? buffer.ToString() : "";
    }

    [DllImport("shlwapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SHLoadIndirectString(string source, StringBuilder output, int outputLength, IntPtr reserved);
}
