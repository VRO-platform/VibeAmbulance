using System.Text;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Audit.Engine;

public static class HtmlReportExporter
{
    public static string ExportToHtml(IReadOnlyList<AuditFinding> findings, string outputPath)
    {
        var sb = new StringBuilder();
        int okCount = findings.Count(f => f.Status == AuditStatus.Ok);
        int warnCount = findings.Count(f => f.Status == AuditStatus.Warning);
        int missCount = findings.Count(f => f.Status == AuditStatus.Missing);
        int errCount = findings.Count(f => f.Status == AuditStatus.Error || f.Status == AuditStatus.Problem);
        int infoCount = findings.Count(f => f.Status == AuditStatus.Info);

        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine($"<html lang=\"{Loc.Language}\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"utf-8\">");
        sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.AppendLine(T("  <title>VibeAmbulance — Отчет аудита Windows</title>"));
        sb.AppendLine("  <style>");
        sb.AppendLine("    body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: #1a1a1a; color: #f0f0f0; margin: 0; padding: 24px; line-height: 1.5; }");
        sb.AppendLine("    .container { max-width: 1000px; margin: 0 auto; }");
        sb.AppendLine("    .header { padding-bottom: 20px; border-bottom: 1px solid #333; margin-bottom: 24px; }");
        sb.AppendLine("    .title { font-size: 26px; font-weight: 600; color: #4cc2ff; margin: 0 0 8px 0; }");
        sb.AppendLine("    .subtitle { color: #888; font-size: 14px; margin: 0; }");
        sb.AppendLine("    .stats { display: flex; gap: 16px; margin-bottom: 28px; flex-wrap: wrap; }");
        sb.AppendLine("    .stat-card { background: #242424; border: 1px solid #383838; border-radius: 8px; padding: 14px 20px; flex: 1; min-width: 140px; }");
        sb.AppendLine("    .stat-val { font-size: 22px; font-weight: 600; margin-bottom: 4px; }");
        sb.AppendLine("    .stat-label { font-size: 12px; color: #aaa; text-transform: uppercase; letter-spacing: 0.5px; }");
        sb.AppendLine("    .section-title { font-size: 18px; font-weight: 600; color: #fff; margin: 24px 0 12px 0; border-left: 4px solid #4cc2ff; padding-left: 10px; }");
        sb.AppendLine("    table { width: 100%; border-collapse: collapse; background: #242424; border-radius: 8px; overflow: hidden; margin-bottom: 24px; border: 1px solid #333; }");
        sb.AppendLine("    th { background: #2b2b2b; text-align: left; padding: 12px 16px; font-size: 13px; color: #aaa; border-bottom: 1px solid #383838; }");
        sb.AppendLine("    td { padding: 12px 16px; border-bottom: 1px solid #2f2f2f; font-size: 14px; vertical-align: top; }");
        sb.AppendLine("    tr:last-child td { border-bottom: none; }");
        sb.AppendLine("    .badge { display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; text-align: center; }");
        sb.AppendLine("    .badge-ok { background: rgba(108, 203, 95, 0.2); color: #6ccb5f; }");
        sb.AppendLine("    .badge-warn { background: rgba(252, 225, 0, 0.2); color: #fce100; }");
        sb.AppendLine("    .badge-miss { background: rgba(179, 136, 255, 0.2); color: #b388ff; }");
        sb.AppendLine("    .badge-err { background: rgba(255, 107, 107, 0.2); color: #ff6b6b; }");
        sb.AppendLine("    .badge-info { background: rgba(76, 194, 255, 0.2); color: #4cc2ff; }");
        sb.AppendLine("    .rec { font-size: 12px; color: #ffbe76; margin-top: 4px; }");
        sb.AppendLine("  </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("  <div class=\"container\">");
        sb.AppendLine("    <div class=\"header\">");
        sb.AppendLine(T("      <h1 class=\"title\">VibeAmbulance — Отчет аудита системы</h1>"));
        sb.AppendLine(T($"      <p class=\"subtitle\">Сформирован: {DateTime.Now:dd.MM.yyyy HH:mm:ss} | Компьютер: {System.Net.WebUtility.HtmlEncode(Environment.MachineName)} | Пользователь: {System.Net.WebUtility.HtmlEncode(Environment.UserName)}</p>"));
        sb.AppendLine("    </div>");

        // Stats cards
        sb.AppendLine("    <div class=\"stats\">");
        sb.AppendLine(T($"      <div class=\"stat-card\"><div class=\"stat-val\" style=\"color:#6ccb5f\">{okCount}</div><div class=\"stat-label\">В норме</div></div>"));
        sb.AppendLine(T($"      <div class=\"stat-card\"><div class=\"stat-val\" style=\"color:#fce100\">{warnCount}</div><div class=\"stat-label\">Предупреждений</div></div>"));
        sb.AppendLine(T($"      <div class=\"stat-card\"><div class=\"stat-val\" style=\"color:#b388ff\">{missCount}</div><div class=\"stat-label\">Отсутствует</div></div>"));
        sb.AppendLine(T($"      <div class=\"stat-card\"><div class=\"stat-val\" style=\"color:#ff6b6b\">{errCount}</div><div class=\"stat-label\">Проблем</div></div>"));
        sb.AppendLine(T($"      <div class=\"stat-card\"><div class=\"stat-val\" style=\"color:#4cc2ff\">{infoCount}</div><div class=\"stat-label\">Инфо</div></div>"));
        sb.AppendLine("    </div>");

        // Group by sections
        foreach (var group in findings.GroupBy(f => f.Section))
        {
            sb.AppendLine($"    <div class=\"section-title\">{System.Net.WebUtility.HtmlEncode(group.Key)}</div>");
            sb.AppendLine("    <table>");
            sb.AppendLine(T("      <thead><tr><th style=\"width:25%\">Параметр</th><th style=\"width:30%\">Значение</th><th style=\"width:15%\">Статус</th><th style=\"width:30%\">Пояснение</th></tr></thead>"));
            sb.AppendLine("      <tbody>");
            foreach (var item in group)
            {
                string badgeClass = item.Status switch
                {
                    AuditStatus.Ok => "badge-ok",
                    AuditStatus.Warning => "badge-warn",
                    AuditStatus.Missing => "badge-miss",
                    AuditStatus.Error or AuditStatus.Problem => "badge-err",
                    _ => "badge-info"
                };
                string badgeText = item.Status switch
                {
                    AuditStatus.Ok => T("В норме"),
                    AuditStatus.Warning => T("Внимание"),
                    AuditStatus.Missing => T("Отсутствует"),
                    AuditStatus.Error or AuditStatus.Problem => T("Ошибка"),
                    _ => T("Инфо")
                };

                sb.AppendLine("        <tr>");
                sb.AppendLine($"          <td><strong>{System.Net.WebUtility.HtmlEncode(item.Name)}</strong></td>");
                sb.AppendLine($"          <td>{System.Net.WebUtility.HtmlEncode(item.Value).Replace("\r\n", "<br>").Replace("\n", "<br>")}</td>");
                sb.AppendLine($"          <td><span class=\"badge {badgeClass}\">{badgeText}</span></td>");
                sb.AppendLine($"          <td>{System.Net.WebUtility.HtmlEncode(item.Explanation).Replace("\r\n", "<br>").Replace("\n", "<br>")}");
                if (!string.IsNullOrEmpty(item.Recommendation))
                {
                    sb.AppendLine(T($"            <div class=\"rec\">Совет: {System.Net.WebUtility.HtmlEncode(item.Recommendation)}</div>"));
                }
                sb.AppendLine("          </td>");
                sb.AppendLine("        </tr>");
            }
            sb.AppendLine("      </tbody>");
            sb.AppendLine("    </table>");
        }

        sb.AppendLine("  </div>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");

        File.WriteAllText(outputPath, sb.ToString(), Encoding.UTF8);
        return outputPath;
    }
}
