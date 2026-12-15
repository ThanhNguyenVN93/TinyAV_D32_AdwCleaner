using System.Text.Json;
using Microsoft.Win32;

namespace TinyAV.Core.Repair;

public sealed record RegBackupEntry(string Hive, string KeyPath, string ValueName, string? ValueType, string? ValueData, bool Existed);

/// <summary>Backup giá trị Registry (JSON) trước khi sửa/xóa, để Rollback.</summary>
public sealed class RegistryBackup
{
    private readonly string _dir;
    private readonly List<RegBackupEntry> _entries = new();
    public RegistryBackup(string dir) { _dir = dir; Directory.CreateDirectory(dir); }

    public static RegistryKey HiveOf(string name) => name == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser;

    public void Record(string hive, string keyPath, string valueName)
    {
        using var k = HiveOf(hive).OpenSubKey(keyPath);
        var v = k?.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        _entries.Add(new(hive, keyPath, valueName, v == null ? null : k!.GetValueKind(valueName).ToString(), v?.ToString(), v != null));
    }

    public string Save(string label)
    {
        var f = Path.Combine(_dir, $"{DateTime.Now:yyyyMMdd_HHmmss}_{label}.json");
        File.WriteAllText(f, JsonSerializer.Serialize(_entries, new JsonSerializerOptions { WriteIndented = true }));
        return f;
    }

    public static void Rollback(string file)
    {
        var entries = JsonSerializer.Deserialize<List<RegBackupEntry>>(File.ReadAllText(file)) ?? new();
        foreach (var e in entries)
        {
            using var k = HiveOf(e.Hive).CreateSubKey(e.KeyPath, true);
            if (!e.Existed) k.DeleteValue(e.ValueName, false);
            else k.SetValue(e.ValueName, e.ValueData!, (RegistryValueKind)Enum.Parse(typeof(RegistryValueKind), e.ValueType!) == RegistryValueKind.DWord ? RegistryValueKind.String : (RegistryValueKind)Enum.Parse(typeof(RegistryValueKind), e.ValueType!));
        }
    }
}
