using System.IO;
using System.Security.Cryptography;
using VibeAmbulance.Core;
using VibeAmbulance.Features.SystemSecurity.Models;

namespace VibeAmbulance.Features.SystemSecurity.Engine;

/// <summary>
/// Checks one file: its signature (WinVerifyTrust), where it is, what its name pretends to be, hashes and entropy.
/// "Safe" is said only about a file whose signature Windows trusts; no signature is not a threat by itself.
/// </summary>
public sealed class SecurityVerificationService
{
    private static readonly HashSet<string> CoreSystemBinaryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "explorer.exe", "csrss.exe", "taskhost.exe", "taskhostw.exe",
        "lsass.exe", "smss.exe", "services.exe", "conhost.exe", "rundll32.exe",
        "winlogon.exe", "spoolsv.exe", "ctfmon.exe", "dwm.exe", "sihost.exe"
    };

    private static readonly HashSet<string> DocumentExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".mp3", ".mp4"
    };

    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".com", ".bat", ".cmd", ".pif", ".js", ".vbs", ".msi"
    };

    /// <summary>Checks a file given by its path or by a command line that starts it.</summary>
    public Task<SecurityVerificationReport> VerifyFileOrTargetAsync(string target, CancellationToken ct = default)
        => Task.Run(() => VerifyFile(EncodingSanitizer.Sanitize(target), ct), ct);

    private static SecurityVerificationReport VerifyFile(string target, CancellationToken ct)
    {
        string? filePath = ExtractFilePath(target);
        if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
        {
            return new SecurityVerificationReport
            {
                Target = target,
                FilePath = filePath,
                Verdict = SecurityThreatVerdict.Unverified,
                Findings = [T("Файл не найден на диске: проверять нечего.")],
                ActionableAdvice = T("Запись ведёт к файлу, которого нет. Обычно так бывает после удаления программы. Угрозы в этом нет, запись можно убрать."),
            };
        }

        var signature = AuthenticodeVerifier.Verify(filePath);
        var (sha256, md5) = ComputeHashes(filePath, ct);
        double entropy = CalculateEntropy(filePath);
        bool isPacked = entropy > 7.2;

        string fileName = Path.GetFileName(filePath);
        bool isInTemp = IsInside(filePath, Path.GetTempPath()) || filePath.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase);
        bool isInAppData = IsInside(filePath, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)) ||
                           IsInside(filePath, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));

        // Real copies of system files live in several folders (WinSxS, servicing…): the signature decides.
        bool isMasquerading = CoreSystemBinaryNames.Contains(fileName) && !signature.IsMicrosoft &&
                              !IsInside(filePath, Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        string innerExtension = Path.GetExtension(Path.GetFileNameWithoutExtension(filePath));
        bool hasDoubleExtension = ExecutableExtensions.Contains(Path.GetExtension(filePath)) && DocumentExtensions.Contains(innerExtension);

        var findings = new List<string> { signature.StatusText + "." };
        var verdict = signature.IsTrusted ? SecurityThreatVerdict.Safe : SecurityThreatVerdict.Unverified;

        if (signature.Status == SignatureStatus.Tampered)
        {
            findings.Add(T("Содержимое файла не совпадает с подписанным: файл повреждён или изменён."));
            verdict = SecurityThreatVerdict.Suspicious;
        }
        if (isInTemp)
        {
            findings.Add(T("Файл лежит во временной папке. Программы не должны постоянно работать оттуда."));
            if (!signature.IsTrusted) verdict = SecurityThreatVerdict.Suspicious;
        }
        if (isPacked)
        {
            findings.Add(T($"Данные сжаты или зашифрованы, файл упакован ({entropy:F2} из 8). Так выглядят установщики, но и вредоносные программы тоже."));
            if (!signature.IsTrusted && isInAppData) verdict = SecurityThreatVerdict.Suspicious;
        }
        if (isMasquerading)
        {
            findings.Add(T($"Файл называется как системный ({fileName}), но лежит не в папке Windows и не подписан Microsoft. Это признак маскировщика."));
            verdict = SecurityThreatVerdict.Malicious;
        }
        if (hasDoubleExtension && !signature.IsTrusted)
        {
            findings.Add(T($"Двойное расширение «{innerExtension}{Path.GetExtension(filePath)}»: программа выдаёт себя за документ или картинку."));
            verdict = SecurityThreatVerdict.Malicious;
        }

        return new SecurityVerificationReport
        {
            Target = target,
            FilePath = filePath,
            Exists = true,
            FileSizeBytes = new FileInfo(filePath).Length,
            Sha256Hash = sha256,
            Md5Hash = md5,
            Signature = signature,
            IsSystemMasquerading = isMasquerading,
            HasDoubleExtension = hasDoubleExtension,
            EntropyScore = entropy,
            IsPacked = isPacked,
            Verdict = verdict,
            Findings = findings,
            ActionableAdvice = verdict switch
            {
                SecurityThreatVerdict.Safe => T("Windows доверяет издателю этого файла, и файл не менялся после подписания. Делать ничего не нужно."),
                SecurityThreatVerdict.Unverified => T("Подтвердить издателя нельзя, но признаков угрозы не найдено. Многие обычные программы не подписаны. Если программа вам незнакома, проверьте файл антивирусом."),
                SecurityThreatVerdict.Suspicious => T("Если вы не ставили эту программу сами, проверьте файл антивирусом и отключите его автозапуск."),
                _ => T("Не запускайте файл. Проверьте компьютер антивирусом, лучше автономной проверкой Microsoft Defender. Если файл запускается сам, отключите его автозапуск."),
            },
        };
    }

    /// <summary>
    /// Describes a listening port. A port number alone proves nothing, so the worst verdict here is "suspicious".
    /// </summary>
    /// <param name="processPath">File of the program that listens, when known: its signature is checked.</param>
    public SecurityVerificationReport VerifyNetworkPort(int port, string protocol, string processName, string localAddress, string? processPath = null)
    {
        bool isLoopback = System.Net.IPAddress.TryParse(localAddress.Trim('[', ']'), out var address) && System.Net.IPAddress.IsLoopback(address);
        var signature = string.IsNullOrEmpty(processPath) ? null : AuthenticodeVerifier.Verify(processPath);

        var findings = new List<string> { T($"Порт {port} ({protocol}) открыла программа «{processName}», адрес {localAddress}.") };
        if (signature is not null) findings.Add(signature.StatusText + ".");

        SecurityThreatVerdict verdict;
        string advice;
        if (isLoopback)
        {
            findings.Add(T("Порт доступен только программам на этом компьютере."));
            verdict = SecurityThreatVerdict.Safe;
            advice = T("Из сети к этому порту подключиться нельзя. Делать ничего не нужно.");
        }
        else if (port is 4444 or 31337 or 12345 && signature is not { IsTrusted: true })
        {
            findings.Add(T("Этот номер порта часто используют программы для скрытого удалённого доступа, а издатель программы не подтверждён."));
            verdict = SecurityThreatVerdict.Suspicious;
            advice = T("Если программа вам незнакома, завершите её и проверьте компьютер антивирусом.");
        }
        else if (port is 135 or 139 or 445 or 3389)
        {
            findings.Add(port == 3389
                ? T("Это удалённый рабочий стол Windows. Он нужен, только если вы подключаетесь к этому компьютеру.")
                : T("Это общий доступ к файлам и службы Windows. В домашней сети это обычное состояние."));
            verdict = SecurityThreatVerdict.Unverified;
            advice = T("Из интернета порт закрывают роутер и брандмауэр Windows. Держите брандмауэр включённым, а в общественных сетях выбирайте профиль «Общедоступная».");
        }
        else
        {
            findings.Add(T("Программа готова принимать подключения из сети. Пропустит ли их компьютер, решает брандмауэр Windows."));
            verdict = signature is { IsTrusted: true } ? SecurityThreatVerdict.Safe : SecurityThreatVerdict.Unverified;
            advice = T("Если программа вам знакома, делать ничего не нужно. Если нет, проверьте её файл антивирусом.");
        }

        return new SecurityVerificationReport
        {
            Target = $"{protocol}:{port}",
            FilePath = processPath,
            Exists = true,
            Signature = signature,
            Verdict = verdict,
            Findings = findings,
            ActionableAdvice = advice,
        };
    }

    private static bool IsInside(string path, string folder)
        => folder.Length > 0 && path.StartsWith(Path.TrimEndingDirectorySeparator(folder) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static string? ExtractFilePath(string target)
    {
        if (string.IsNullOrWhiteSpace(target)) return null;

        string trimmed = Environment.ExpandEnvironmentVariables(target.Trim('\"', '\'', ' '));

        // If file exists directly
        if (File.Exists(trimmed)) return trimmed;

        // Strip arguments e.g. "C:\Program Files\App\app.exe" --arg
        int exeIdx = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0)
        {
            string candidate = trimmed.Substring(0, exeIdx + 4).Trim('\"', ' ');
            if (File.Exists(candidate)) return candidate;
        }

        int dllIdx = trimmed.IndexOf(".dll", StringComparison.OrdinalIgnoreCase);
        if (dllIdx > 0)
        {
            string candidate = trimmed.Substring(0, dllIdx + 4).Trim('\"', ' ');
            if (File.Exists(candidate)) return candidate;
        }

        string? extracted = VibeAmbulance.Features.RegistryCleaner.Engine.RegistryScanner.ExtractExecutablePath(trimmed);
        if (!string.IsNullOrEmpty(extracted) && File.Exists(extracted))
        {
            return extracted;
        }

        return File.Exists(trimmed) ? trimmed : null;
    }

    private static (string? Sha256, string? Md5) ComputeHashes(string filePath, CancellationToken ct)
    {
        try
        {
            using var stream = File.OpenRead(filePath);
            using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            var buffer = new byte[1024 * 1024];
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                ct.ThrowIfCancellationRequested();
                sha256.AppendData(buffer, 0, read);
                md5.AppendData(buffer, 0, read);
            }
            return (Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant(), Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, null);
        }
    }

    private static double CalculateEntropy(string filePath)
    {
        try
        {
            using var stream = File.OpenRead(filePath);
            byte[] buffer = new byte[Math.Min(512 * 1024, stream.Length)];
            int bytesRead = stream.Read(buffer, 0, buffer.Length);
            if (bytesRead == 0) return 0.0;

            int[] frequencies = new int[256];
            for (int i = 0; i < bytesRead; i++)
            {
                frequencies[buffer[i]]++;
            }

            double entropy = 0.0;
            for (int i = 0; i < 256; i++)
            {
                if (frequencies[i] > 0)
                {
                    double p = (double)frequencies[i] / bytesRead;
                    entropy -= p * Math.Log2(p);
                }
            }

            return entropy;
        }
        catch
        {
            return 0.0;
        }
    }
}
