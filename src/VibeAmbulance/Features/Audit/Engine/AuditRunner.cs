using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Audit.Engine;

public sealed class AuditRunner
{
    public IReadOnlyList<IAuditCheck> Checks { get; }

    public AuditRunner(IEnumerable<IAuditCheck>? checks = null)
    {
        Checks = (checks ?? CreateDefaultChecks()).ToList();
    }

    public static IReadOnlyList<IAuditCheck> CreateDefaultChecks() => new IAuditCheck[]
    {
        new SystemAuditCheck(),
        new GroupPolicyAuditCheck(),
        new WindowsComponentsAuditCheck(),
        new WindowsUpdateAuditCheck(),
        new ServicesAndStartupAuditCheck(),
        new IntegrityAndDisksAuditCheck(isSlow: false)
    };

    public async Task<IReadOnlyList<AuditFinding>> RunAllAsync(
        IProgress<string>? log,
        bool includeSlow,
        CancellationToken ct)
    {
        var allFindings = new List<AuditFinding>();

        foreach (var check in Checks)
        {
            ct.ThrowIfCancellationRequested();
            if (check.IsSlow && !includeSlow) continue;

            try
            {
                var findings = await check.RunAsync(log ?? new Progress<string>(), ct).ConfigureAwait(false);
                allFindings.AddRange(findings);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                allFindings.Add(new AuditFinding(
                    check.Section,
                    T("Ошибка проверки"),
                    T("Сбой выполнения"),
                    AuditStatus.Error,
                    ex.Message));
            }
        }

        return allFindings;
    }
}
