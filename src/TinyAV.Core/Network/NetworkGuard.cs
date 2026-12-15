using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using TinyAV.Core.Models;

namespace TinyAV.Core.Network;

/// <summary>
/// Bảo vệ mạng mức nhẹ: tải feed IP C2 (Feodo Tracker) & domain độc hại (HaGeZi TIF),
/// kiểm tra kết nối TCP đang mở và tạo/gỡ rule chặn outbound trên Windows Firewall.
/// </summary>
public sealed class NetworkGuard
{
    public const string FeodoIpUrl = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";
    public const string HageziTifUrl = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt";
    private const string RulePrefix = "TinyAV-Block-C2";

    private readonly string _dbDir;
    public HashSet<string> BlockedIps { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> BlockedDomains { get; } = new(StringComparer.OrdinalIgnoreCase);

    public NetworkGuard(string dbDir)
    {
        _dbDir = dbDir;
        LoadLocal();
    }

    public void LoadLocal()
    {
        BlockedIps.Clear();
        BlockedDomains.Clear();
        var ipFile = Path.Combine(_dbDir, "c2_ips.txt");
        if (File.Exists(ipFile))
            foreach (var l in File.ReadLines(ipFile))
                if (ParseIpLine(l) is string ip) BlockedIps.Add(ip);

        var domFile = Path.Combine(_dbDir, "c2_domains.txt");
        if (File.Exists(domFile))
            foreach (var l in File.ReadLines(domFile))
                if (ParseDomainLine(l) is string d) BlockedDomains.Add(d);
    }

    public static string? ParseIpLine(string raw)
    {
        var t = raw.Trim();
        if (t.Length == 0 || t.StartsWith("#")) return null;
        return IPAddress.TryParse(t, out var ip) ? ip.ToString() : null;
    }

    public static string? ParseDomainLine(string raw)
    {
        var t = raw.Trim();
        if (t.Length == 0 || t.StartsWith("#") || t.StartsWith("!")) return null;
        if (t.Contains(' ')) t = t.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "";
        t = t.Trim().ToLowerInvariant();
        return t.Contains('.') && !t.Contains('/') ? t : null;
    }

    public bool IsBlockedIp(string ip) => BlockedIps.Contains(ip.Trim());

    public bool IsBlockedDomain(string host)
    {
        var h = host.Trim().ToLowerInvariant();
        if (BlockedDomains.Contains(h)) return true;
        int dot = h.IndexOf('.');
        while (dot > 0 && dot + 1 < h.Length)
        {
            h = h.Substring(dot + 1);
            if (BlockedDomains.Contains(h)) return true;
            dot = h.IndexOf('.');
        }
        return false;
    }

    public (int Ips, int Domains) UpdateFeeds()
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        Directory.CreateDirectory(_dbDir);
        using var wc = new WebClient();
        wc.Headers["User-Agent"] = "TinyAV-NetworkGuard/1.0";

        var ipText = wc.DownloadString(FeodoIpUrl);
        var ips = ipText.Split('\n').Select(ParseIpLine).Where(x => x != null).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        File.WriteAllLines(Path.Combine(_dbDir, "c2_ips.txt"), ips!);

        var domText = wc.DownloadString(HageziTifUrl);
        var doms = domText.Split('\n').Select(ParseDomainLine).Where(x => x != null).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        File.WriteAllLines(Path.Combine(_dbDir, "c2_domains.txt"), doms!);

        LoadLocal();
        return (BlockedIps.Count, BlockedDomains.Count);
    }

    public IEnumerable<Detection> ScanActiveConnections()
    {
        if (BlockedIps.Count == 0) yield break;
        TcpConnectionInformation[] conns;
        try { conns = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections(); }
        catch { yield break; }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in conns)
        {
            var rip = c.RemoteEndPoint.Address.ToString();
            if (IsBlockedIp(rip) && seen.Add(rip))
                yield return new Detection(DetectionKind.Process, Severity.Critical, "Network.C2Connection",
                    $"{rip}:{c.RemoteEndPoint.Port}", $"Phát hiện kết nối TCP tới IP C2 ({c.State})");
        }
    }

    public (bool Success, string Message) ApplyFirewallBlock()
    {
        if (BlockedIps.Count == 0) return (false, "Chưa có danh sách IP C2 (hãy cập nhật feed trước).");
        RemoveFirewallBlock();
        var ips = BlockedIps.ToList();
        int batch = 0;
        for (int i = 0; i < ips.Count; i += 200)
        {
            batch++;
            var slice = string.Join(",", ips.Skip(i).Take(200));
            var (code, err) = RunNetsh($"advfirewall firewall add rule name=\"{RulePrefix}-{batch}\" dir=out action=block remoteip={slice} enable=yes");
            if (code != 0) return (false, string.IsNullOrEmpty(err) ? "Không tạo được Firewall rule (cần quyền Admin)." : err);
        }
        return (true, $"Đã tạo {batch} Windows Firewall rule chặn {ips.Count} IP C2.");
    }

    public static void RemoveFirewallBlock()
    {
        for (int i = 1; i <= 20; i++)
            RunNetsh($"advfirewall firewall delete rule name=\"{RulePrefix}-{i}\"");
    }

    private static (int Code, string Err) RunNetsh(string args)
    {
        using var p = Process.Start(new ProcessStartInfo("netsh.exe", args)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        });
        p?.WaitForExit(15000);
        return (p?.ExitCode ?? -1, p?.StandardError.ReadToEnd().Trim() ?? "");
    }
}
