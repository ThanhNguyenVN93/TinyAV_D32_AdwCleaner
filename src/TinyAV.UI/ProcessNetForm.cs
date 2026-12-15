using System.Diagnostics;
using System.Drawing;
using TinyAV.Core.Cloud;
using TinyAV.Core.Scanners;

namespace TinyAV.UI;

public sealed class ProcessNetForm : Form
{
    private readonly AppServices _app;
    private readonly ListView _lv;
    private readonly TextBox _searchBox;
    private readonly CheckBox _unsignedOnly;
    private readonly CheckBox _netOnly;
    private readonly Button _btnRefresh;
    private readonly Button _btnKill;
    private readonly Button _btnVt;
    private readonly Button _btnOpenDir;
    private readonly Button _btnMem;
    private readonly Label _summary;
    private List<ProcessNetEntry> _all = new();

    public ProcessNetForm(AppServices app)
    {
        _app = app;
        Text = "Trình xem Tiến trình & Kết nối mạng (Process / Net Viewer)";
        Size = new Size(1020, 620);
        MinimumSize = new Size(820, 480);
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Segoe UI", 9.5f);
        BackColor = UiKit.Bg;
        Padding = new Padding(14);

        _searchBox = new TextBox { Width = 230 };
        _searchBox.TextChanged += (_, _) => ApplyFilter();
        _unsignedOnly = new CheckBox { Text = "Chỉ hiện chưa ký số", AutoSize = true, Margin = new Padding(10, 6, 6, 0) };
        _unsignedOnly.CheckedChanged += (_, _) => ApplyFilter();
        _netOnly = new CheckBox { Text = "Chỉ hiện có TCP ngoài", AutoSize = true, Margin = new Padding(6, 6, 10, 0) };
        _netOnly.CheckedChanged += (_, _) => ApplyFilter();
        _btnRefresh = UiKit.Btn("Làm mới", async (_, _) => await RefreshAsync(), true, 110);

        var topBar = UiKit.Row(
            new Label { Text = "Lọc:", AutoSize = true, Margin = new Padding(0, 6, 6, 0) },
            _searchBox,
            _unsignedOnly,
            _netOnly,
            _btnRefresh);

        _summary = new Label { Text = "Đang tải danh sách tiến trình & kết nối TCP…", Dock = DockStyle.Top, Height = 24, ForeColor = Color.DimGray };

        _lv = UiKit.List(("PID", 65), ("Tiến trình", 155), ("Chữ ký số", 175), ("Kết nối TCP ngoài", 270), ("Đường dẫn", 300));
        _lv.DoubleClick += (_, _) => ShowDetails();
        _lv.SelectedIndexChanged += (_, _) => UpdateActionButtons();

        _btnKill = UiKit.Btn("Kill tiến trình", (_, _) => KillSelected(), true, 145);
        _btnKill.BackColor = Color.Firebrick;
        _btnKill.FlatAppearance.BorderColor = Color.Firebrick;
        _btnVt = UiKit.Btn("Tra VirusTotal", async (_, _) => await LookupVtAsync(), false, 145);
        _btnOpenDir = UiKit.Btn("Mở thư mục", (_, _) => OpenContainingFolder(), false, 130);
        _btnMem = UiKit.Btn("Quét Injection (RAM)", async (_, _) => await ScanMemoryAsync(), false, 175);
        var btnClose = UiKit.Btn("Đóng", (_, _) => Close(), false, 95);
        var bottomBar = UiKit.Row(_btnKill, _btnVt, _btnOpenDir, _btnMem, btnClose);
        bottomBar.Dock = DockStyle.Bottom;

        Controls.Add(_lv);
        Controls.Add(bottomBar);
        Controls.Add(_summary);
        Controls.Add(topBar);

        UpdateActionButtons();
        Shown += async (_, _) => await RefreshAsync();
    }

    private ProcessNetEntry? SelectedEntry =>
        _lv.SelectedItems.Count > 0 ? _lv.SelectedItems[0].Tag as ProcessNetEntry : null;

    private void UpdateActionButtons()
    {
        var e = SelectedEntry;
        _btnKill.Enabled = e != null;
        _btnVt.Enabled = e != null && !string.IsNullOrEmpty(e.ExePath) && File.Exists(e.ExePath);
        _btnOpenDir.Enabled = _btnVt.Enabled;
    }

    private async Task RefreshAsync()
    {
        _btnRefresh.Enabled = false;
        _summary.Text = "Đang quét tiến trình, chữ ký số và bảng kết nối TCP…";
        Cursor = Cursors.WaitCursor;
        try
        {
            _all = await Task.Run(() => ProcessNetInspector.Snapshot());
            ApplyFilter();
        }
        finally
        {
            Cursor = Cursors.Default;
            _btnRefresh.Enabled = true;
        }
    }

    private void ApplyFilter()
    {
        var q = _searchBox.Text.Trim();
        bool uOnly = _unsignedOnly.Checked;
        bool nOnly = _netOnly.Checked;

        _lv.BeginUpdate();
        _lv.Items.Clear();
        int unsignedCount = 0, netCount = 0, shown = 0;

        foreach (var e in _all)
        {
            bool isUnsigned = !e.Signed && !string.IsNullOrEmpty(e.ExePath);
            if (isUnsigned) unsignedCount++;
            if (e.ExternalTcp.Count > 0) netCount++;

            if (uOnly && !isUnsigned) continue;
            if (nOnly && e.ExternalTcp.Count == 0) continue;

            var tcpText = e.ExternalTcp.Count == 0
                ? "(không)"
                : string.Join(", ", e.ExternalTcp.Take(3).Select(c => c.RemoteEndpoint)) +
                  (e.ExternalTcp.Count > 3 ? $" (+{e.ExternalTcp.Count - 3})" : "");

            if (!string.IsNullOrEmpty(q))
            {
                bool hit = e.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || e.Pid.ToString().Contains(q)
                    || (e.ExePath?.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0)
                    || (e.Signer?.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0)
                    || e.ExternalTcp.Any(c => c.RemoteEndpoint.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!hit) continue;
            }

            string sigText = string.IsNullOrEmpty(e.ExePath)
                ? "(không truy cập được)"
                : e.Signed
                    ? "✔ " + (string.IsNullOrWhiteSpace(e.Signer) ? "Đã ký số" : e.Signer)
                    : "✘ CHƯA KÝ SỐ";

            var item = new ListViewItem(new[]
            {
                e.Pid.ToString(),
                e.Name,
                sigText,
                tcpText,
                e.ExePath ?? "(Protected / System)"
            })
            { Tag = e };

            if (isUnsigned && e.ExternalTcp.Count > 0)
                item.ForeColor = Color.Firebrick;
            else if (isUnsigned)
                item.ForeColor = Color.DarkOrange;
            else if (string.IsNullOrEmpty(e.ExePath))
                item.ForeColor = Color.DimGray;

            _lv.Items.Add(item);
            shown++;
        }

        _lv.EndUpdate();
        _summary.Text = $"Hiển thị {shown}/{_all.Count} tiến trình  •  Chưa ký số: {unsignedCount}  •  Có TCP ngoài: {netCount}";
        UpdateActionButtons();
    }

    private void ShowDetails()
    {
        var e = SelectedEntry;
        if (e == null) return;
        var tcp = e.ExternalTcp.Count == 0
            ? "  (không có kết nối TCP ngoài)"
            : string.Join("\n", e.ExternalTcp.Select(c => $"  {c.LocalAddress}:{c.LocalPort} → {c.RemoteEndpoint}"));
        MessageBox.Show(this,
            $"Tiến trình: {e.Name} (PID {e.Pid})\n" +
            $"Đường dẫn: {e.ExePath ?? "(không truy cập được)"}\n" +
            $"Chữ ký số: {(e.Signed ? "Hợp lệ (" + (e.Signer ?? "?") + ")" : "CHƯA KÝ SỐ / không xác minh được")}\n\n" +
            $"Kết nối TCP ngoài ({e.ExternalTcp.Count}):\n{tcp}",
            "Chi tiết tiến trình",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
    }

    private void KillSelected()
    {
        var e = SelectedEntry;
        if (e == null) return;
        if (e.Pid == Process.GetCurrentProcess().Id)
        {
            MessageBox.Show(this, "Không thể tự Kill chính TinyAV từ đây.", "Kill tiến trình", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        if (MessageBox.Show(this, $"Kết thúc ngay tiến trình:\n{e.Name} (PID {e.Pid})?\n{e.ExePath}", "Xác nhận Kill", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
            return;
        try
        {
            using var p = Process.GetProcessById(e.Pid);
            p.Kill();
            TinyAV.Core.AppLog.Warn($"ProcessNetViewer: đã Kill {e.Name} (PID {e.Pid}) {e.ExePath}");
            _ = RefreshAsync();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Không thể Kill tiến trình: " + ex.Message, "Lỗi Kill", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private async Task LookupVtAsync()
    {
        var e = SelectedEntry;
        if (e == null || string.IsNullOrEmpty(e.ExePath) || !File.Exists(e.ExePath)) return;

        Cursor = Cursors.WaitCursor;
        _btnVt.Enabled = false;
        try
        {
            string sha256 = await Task.Run(() =>
                BitConverter.ToString(HashScanner.ComputeBoth(e.ExePath!).Sha256).Replace("-", "").ToLowerInvariant());

            var keys = CloudKeys.Load(_app.BaseDir);
            var vtKey = keys.KeyFor("VirusTotal");
            var webUrl = $"https://www.virustotal.com/gui/file/{sha256}";

            if (string.IsNullOrWhiteSpace(vtKey))
            {
                if (MessageBox.Show(this,
                    $"Chưa lưu VirusTotal API key trong Cài đặt.\n\nFile: {e.ExePath}\nSHA-256: {sha256}\n\nMở trang kết quả VirusTotal trên trình duyệt?",
                    "Tra VirusTotal", MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
                {
                    Process.Start(new ProcessStartInfo(webUrl) { UseShellExecute = true });
                }
                return;
            }

            var vt = new VirusTotalProvider(vtKey);
            var v = await Task.Run(() => vt.LookupAsync(sha256, CancellationToken.None));
            var msg = v.Error != null
                ? $"Lỗi tra VirusTotal: {v.Error}"
                : $"Kết quả VirusTotal: {v}\nEngines: {(v.Engines.Count > 0 ? string.Join(", ", v.Engines) : "(không có phát hiện)")}";

            if (MessageBox.Show(this,
                $"File: {e.ExePath}\nSHA-256: {sha256}\n\n{msg}\n\nMở trang VirusTotal trên trình duyệt?",
                "Tra VirusTotal", MessageBoxButtons.YesNo,
                v.IsMalicious ? MessageBoxIcon.Warning : MessageBoxIcon.Information) == DialogResult.Yes)
            {
                Process.Start(new ProcessStartInfo(webUrl) { UseShellExecute = true });
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Lỗi tra VirusTotal: " + ex.Message, "Tra VirusTotal", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            Cursor = Cursors.Default;
            UpdateActionButtons();
        }
    }

    private async Task ScanMemoryAsync()
    {
        _btnMem.Enabled = false;
        Cursor = Cursors.WaitCursor;
        _summary.Text = "Đang quét bộ nhớ (MEM_PRIVATE + RWX) các tiến trình đang chạy…";
        try
        {
            var hits = await Task.Run(() => MemoryScanner.ScanAll());
            if (hits.Count == 0)
            {
                MessageBox.Show(this, "Không phát hiện vùng nhớ RWX đáng ngờ (Reflective DLL / Shellcode) ngoài các tiến trình JIT chuẩn.", "Quét Injection (RAM)", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var lines = hits.Take(20).Select(h =>
                $"• {h.ProcessName} (PID {h.Pid}) @ 0x{h.BaseAddress:X} ({h.RegionSize / 1024} KB) — {h.Kind}");
            var more = hits.Count > 20 ? $"\n… và {hits.Count - 20} vùng nhớ khác." : "";
            MessageBox.Show(this, $"Phát hiện {hits.Count} vùng nhớ thực thi RWX đáng ngờ:\n\n{string.Join("\n", lines)}{more}", "Quét Injection (RAM)", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            Cursor = Cursors.Default;
            _btnMem.Enabled = true;
            ApplyFilter();
        }
    }

    private void OpenContainingFolder()
    {
        var e = SelectedEntry;
        if (e == null || string.IsNullOrEmpty(e.ExePath) || !File.Exists(e.ExePath)) return;
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{e.ExePath}\"") { UseShellExecute = true });
    }
}
