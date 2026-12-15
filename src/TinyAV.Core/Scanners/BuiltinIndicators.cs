namespace TinyAV.Core.Scanners;

/// <summary>
/// Danh sách indicator adware/PUP/hijacker nổi tiếng (do dự án tự biên soạn, nhỏ nhưng ít báo nhầm).
/// Luôn được gộp với adw_indicators.json (file có thể bổ sung, không thể làm mất danh sách này).
/// Không chứa ID extension trình duyệt vì không thể xác minh offline — thêm vào adw_indicators.json khi có nguồn đáng tin.
/// </summary>
public static class BuiltinIndicators
{
    public const string Version = "builtin-2026.12.15";

    // Mỗi họ: thư mục cài đặt đặc trưng (đã mở rộng %ENV%).
    private static readonly string[] Dirs =
    {
        // Conduit / Search Protect / Trovi / ClientConnect
        @"%ProgramFiles%\Conduit", @"%ProgramFiles(x86)%\Conduit", @"%LocalAppData%\Conduit", @"%AppData%\Conduit",
        @"%ProgramFiles%\SearchProtect", @"%ProgramFiles(x86)%\SearchProtect", @"%ProgramFiles%\Conduit\SearchProtect",
        @"%ProgramFiles(x86)%\ClientConnect", @"%ProgramData%\Conduit",
        // Babylon
        @"%ProgramFiles%\BabylonToolbar", @"%ProgramFiles(x86)%\BabylonToolbar", @"%ProgramFiles%\Babylon", @"%ProgramFiles(x86)%\Babylon", @"%ProgramData%\Babylon",
        // Ask
        @"%ProgramFiles%\AskPartnerNetwork", @"%ProgramFiles(x86)%\AskPartnerNetwork", @"%ProgramFiles%\Ask.com", @"%ProgramFiles(x86)%\Ask.com",
        // Yontoo, SweetIM, MyWebSearch, Genieo, Wajam
        @"%ProgramFiles%\Yontoo", @"%ProgramFiles(x86)%\Yontoo", @"%AppData%\Yontoo",
        @"%ProgramFiles%\SweetIM", @"%ProgramFiles(x86)%\SweetIM", @"%AppData%\SweetIM",
        @"%ProgramFiles%\MyWebSearch", @"%ProgramFiles(x86)%\MyWebSearch", @"%AppData%\MyWebSearch",
        @"%ProgramFiles%\Genieo", @"%ProgramFiles(x86)%\Genieo", @"%AppData%\Genieo",
        @"%ProgramFiles%\Wajam", @"%ProgramFiles(x86)%\Wajam", @"%LocalAppData%\Wajam",
        // Superfish (Lenovo VisualDiscovery)
        @"%ProgramFiles%\Lenovo\VisualDiscovery", @"%ProgramFiles(x86)%\Lenovo\VisualDiscovery",
        // Wave Browser / Wavesor, OneStart / DefaultTab
        @"%LocalAppData%\WaveBrowser", @"%LocalAppData%\Wavesor", @"%ProgramFiles%\Wavesor", @"%ProgramFiles(x86)%\Wavesor",
        @"%LocalAppData%\OneStart.ai", @"%LocalAppData%\DefaultTab",
    };

    private static readonly string[] RegKeys =
    {
        @"HKCU\Software\Conduit", @"HKLM\SOFTWARE\Conduit", @"HKLM\SOFTWARE\WOW6432Node\Conduit",
        @"HKCU\Software\SearchProtect", @"HKLM\SOFTWARE\SearchProtect", @"HKLM\SOFTWARE\WOW6432Node\SearchProtect",
        @"HKCU\Software\Babylon", @"HKLM\SOFTWARE\Babylon", @"HKLM\SOFTWARE\WOW6432Node\Babylon",
        @"HKCU\Software\AskPartnerNetwork", @"HKLM\SOFTWARE\AskPartnerNetwork", @"HKLM\SOFTWARE\WOW6432Node\AskPartnerNetwork",
        @"HKCU\Software\Yontoo", @"HKLM\SOFTWARE\Yontoo", @"HKLM\SOFTWARE\WOW6432Node\Yontoo",
        @"HKCU\Software\SweetIM", @"HKLM\SOFTWARE\SweetIM", @"HKLM\SOFTWARE\WOW6432Node\SweetIM",
        @"HKCU\Software\MyWebSearch", @"HKLM\SOFTWARE\MyWebSearch", @"HKLM\SOFTWARE\WOW6432Node\MyWebSearch",
        @"HKCU\Software\Genieo", @"HKLM\SOFTWARE\Genieo", @"HKLM\SOFTWARE\WOW6432Node\Genieo",
        @"HKCU\Software\Wajam", @"HKLM\SOFTWARE\Wajam",
        @"HKCU\Software\Wavesor", @"HKLM\SOFTWARE\Wavesor",
    };

    // Chuỗi con của tên nhà phát hành chữ ký số (so khớp không phân biệt hoa thường) cho mục khởi động (Run key).
    private static readonly string[] Signers =
    {
        "Conduit", "ClientConnect", "Babylon", "Mindspark", "Genieo", "Somoto", "Crossrider", "Bandoo",
        "Spigot, Inc", "Wajam", "Wavesor", "DefaultTab", "Linkury",
    };

    private static readonly string[] Hijackers =
    {
        "conduit.com", "search.conduit.com", "trovi.com", "babylon.com", "search.babylon.com",
        "mywebsearch.com", "ask.com", "search.ask.com", "sweetim.com", "istartsurf.com",
        "delta-homes.com", "mystartsearch.com", "nationzoom.com", "v9.com", "22find.com",
        "qvo6.com", "omiga-plus.com", "search-gol.com", "snapdo.com", "hao123.com",
        "default-search.net", "search.genieo.com", "onestart.ai", "wavebrowser.co"
    };

    /// <summary>Gộp danh sách có sẵn vào ind (không trùng lặp).</summary>
    public static AdwIndicators Merge(AdwIndicators ind)
    {
        static void Add(List<string> l, IEnumerable<string> items) { foreach (var i in items) if (!l.Contains(i, StringComparer.OrdinalIgnoreCase)) l.Add(i); }
        Add(ind.Paths, Dirs); Add(ind.RegistryKeys, RegKeys); Add(ind.BlockedSigners, Signers); Add(ind.HijackerDomains, Hijackers);
        if (string.IsNullOrEmpty(ind.Version)) ind.Version = Version;
        return ind;
    }
}
