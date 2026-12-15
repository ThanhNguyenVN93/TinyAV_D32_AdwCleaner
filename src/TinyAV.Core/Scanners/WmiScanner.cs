using System.Management;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>WMI persistence: root\subscription — CommandLine/ActiveScript consumer + binding.</summary>
public static class WmiScanner
{
    private const string Scope = @"root\subscription";

    public static IEnumerable<Detection> Scan()
    {
        var found = new List<Detection>();
        try
        {
            foreach (var cls in new[] { "CommandLineEventConsumer", "ActiveScriptEventConsumer" })
            {
                using var s = new ManagementObjectSearcher(Scope, $"SELECT * FROM {cls}");
                foreach (ManagementObject o in s.Get())
                {
                    var name = o["Name"]?.ToString() ?? "?";
                    var cmd = o["CommandLineTemplate"]?.ToString() ?? o["ScriptText"]?.ToString() ?? o["ScriptFileName"]?.ToString();
                    found.Add(new Detection(DetectionKind.Persistence, Severity.Critical, "Persistence.WMI." + cls, $"{Scope}:{cls}.Name=\"{name}\"", cmd));
                }
            }
        }
        catch (ManagementException) { }
        catch (UnauthorizedAccessException) { }
        catch (System.Runtime.InteropServices.COMException) { }
        return found;
    }

    /// <summary>Xóa consumer cùng các binding trỏ tới nó (target dạng root\subscription:Class.Name="x").</summary>
    public static bool Remove(string target)
    {
        try
        {
            var i = target.IndexOf(':'); var rel = target.Substring(i + 1);
            using var obj = new ManagementObject(Scope, rel, null);
            obj.Get();
            using (var s = new ManagementObjectSearcher(Scope, "SELECT * FROM __FilterToConsumerBinding"))
                foreach (ManagementObject b in s.Get())
                    if ((b["Consumer"]?.ToString() ?? "").Replace("\\\\", "\\").Contains(rel.Replace("\\\\", "\\"))) b.Delete();
            obj.Delete();
            return true;
        }
        catch { return false; }
    }
}
