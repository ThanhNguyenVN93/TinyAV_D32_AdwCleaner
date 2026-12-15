using Microsoft.Win32;

namespace TinyAV.Core.Repair;

public sealed record HealthCheckItem(string Id, string Name, bool Healthy, string Detail);

/// <summary>Kiểm tra các cấu hình bảo mật Windows thường bị mã độc tắt ngầm (UAC, SmartScreen, Defender, Firewall, SMBv1).</summary>
public static class SecurityHealthChecker
{
    private static object? ReadVal(string sub, string name)
    {
        try { using var k = Registry.LocalMachine.OpenSubKey(sub); return k?.GetValue(name); }
        catch { return null; }
    }

    public static List<HealthCheckItem> CheckAll()
    {
        var list = new List<HealthCheckItem>();

        // 1. UAC
        var lua = ReadVal(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
        bool uacOk = lua == null || Convert.ToInt32(lua) != 0;
        list.Add(new("UAC", "User Account Control (UAC)", uacOk, uacOk ? "Đang bật" : "ĐÃ BỊ TẮT (EnableLUA=0)"));

        // 2. SmartScreen
        var ss = ReadVal(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled")?.ToString();
        bool ssOk = !string.Equals(ss, "Off", StringComparison.OrdinalIgnoreCase);
        list.Add(new("SmartScreen", "Windows SmartScreen", ssOk, ssOk ? $"Đang bật ({ss ?? "Mặc định"})" : "ĐÃ BỊ TẮT (Off)"));

        // 3. Defender Policies
        var disAs = ReadVal(@"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware");
        var disRt = ReadVal(@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring");
        bool defOk = (disAs == null || Convert.ToInt32(disAs) == 0) && (disRt == null || Convert.ToInt32(disRt) == 0);
        list.Add(new("DefenderPolicy", "Policy Windows Defender", defOk, defOk ? "Không bị policy chặn" : "Đang bị Group Policy vô hiệu hóa"));

        // 4. Windows Firewall
        var fwProfiles = new[] { "DomainProfile", "StandardProfile", "PublicProfile" };
        var fwOff = fwProfiles.Where(p =>
        {
            var v = ReadVal($@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{p}", "EnableFirewall");
            return v != null && Convert.ToInt32(v) == 0;
        }).ToList();
        list.Add(new("Firewall", "Windows Firewall", fwOff.Count == 0,
            fwOff.Count == 0 ? "Đang bật trên cả 3 profile" : "Đang TẮT ở: " + string.Join(", ", fwOff)));

        // 5. SMBv1
        var smb1 = ReadVal(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
        bool smbOk = smb1 == null || Convert.ToInt32(smb1) == 0;
        list.Add(new("SMBv1", "Chặn giao thức cũ SMBv1", smbOk, smbOk ? "Đã tắt / an toàn" : "SMBv1 ĐANG BẬT (rủi ro EternalBlue/WannaCry)"));

        return list;
    }

    public static RemediationResult Fix(string id, string backupDir)
    {
        Directory.CreateDirectory(backupDir);
        try
        {
            var bk = new RegistryBackup(backupDir);
            switch (id)
            {
                case "UAC":
                    bk.Record("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
                    bk.Save("health_uac");
                    using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", true))
                    {
                        if (k == null) return new(false, "Cần quyền Admin");
                        k.SetValue("EnableLUA", 1, RegistryValueKind.DWord);
                    }
                    AppLog.Info("SecurityHealth: đã bật lại UAC (EnableLUA=1)");
                    return new(true, "Đã bật lại UAC (EnableLUA=1)");

                case "SmartScreen":
                    bk.Record("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
                    bk.Save("health_smartscreen");
                    using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", true))
                    {
                        if (k == null) return new(false, "Cần quyền Admin");
                        k.SetValue("SmartScreenEnabled", "Warn", RegistryValueKind.String);
                    }
                    AppLog.Info("SecurityHealth: đã bật lại SmartScreen (Warn)");
                    return new(true, "Đã bật lại SmartScreen (Warn)");

                case "DefenderPolicy":
                    bk.Record("HKLM", @"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware");
                    bk.Record("HKLM", @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring");
                    bk.Save("health_defender");
                    using (var k1 = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows Defender", true))
                        k1?.DeleteValue("DisableAntiSpyware", false);
                    using (var k2 = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", true))
                        k2?.DeleteValue("DisableRealtimeMonitoring", false);
                    AppLog.Info("SecurityHealth: đã gỡ policy chặn Windows Defender");
                    return new(true, "Đã gỡ policy chặn Windows Defender");

                case "Firewall":
                    foreach (var p in new[] { "DomainProfile", "StandardProfile", "PublicProfile" })
                    {
                        var sub = $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{p}";
                        bk.Record("HKLM", sub, "EnableFirewall");
                        using var k = Registry.LocalMachine.OpenSubKey(sub, true);
                        k?.SetValue("EnableFirewall", 1, RegistryValueKind.DWord);
                    }
                    bk.Save("health_firewall");
                    AppLog.Info("SecurityHealth: đã bật lại Windows Firewall (3 profiles)");
                    return new(true, "Đã bật lại Windows Firewall cho cả 3 profile");

                case "SMBv1":
                    var smbSub = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
                    bk.Record("HKLM", smbSub, "SMB1");
                    bk.Save("health_smbv1");
                    using (var k = Registry.LocalMachine.CreateSubKey(smbSub, true))
                        k?.SetValue("SMB1", 0, RegistryValueKind.DWord);
                    AppLog.Info("SecurityHealth: đã tắt SMBv1 (SMB1=0)");
                    return new(true, "Đã tắt SMBv1 (SMB1=0)");

                default:
                    return new(false, "Mục không hợp lệ");
            }
        }
        catch (UnauthorizedAccessException) { return new(false, "Cần chạy TinyAV với quyền Admin"); }
        catch (Exception ex) { return new(false, ex.Message); }
    }
}
