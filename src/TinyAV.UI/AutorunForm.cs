using System.Diagnostics;
using System.Drawing;
using TinyAV.Core.Repair;

namespace TinyAV.UI;

public sealed class AutorunForm : Form
{
    private readonly AppServices _app;
    private readonly ListView _lv;
    private readonly TextBox _searchBox;
    private readonly CheckBox _unsignedOnly;
    private readonly Button _btnRefresh, _btnDelete, _btnOpenDir;
    private readonly Label _summary;
    private List<AutorunEntry> _all = new();

    public AutorunForm(AppServices app)
    {
        _app = app;
        Text = "Quản lý Khởi động cùng Windows (Autoruns Mini)";
        Size = new Size(1000, 600);
        MinimumSize = new Size(800, 460);
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Segoe UI", 9.5f);
        BackColor = UiKit.Bg;
        Padding = new Padding(14);

        _searchBox = new TextBox { Width = 240 };
        _searchBox.TextChanged += (_, _) => ApplyFilter();
        _unsignedOnly = new CheckBox { Text = "Chỉ hiện chưa ký số", AutoSize = true, Margin = new Padding(10, 6, 10, 0) };
        _unsignedOnly.CheckedChanged += (_, _) => ApplyFilter();
        _btnRefresh = UiKit.Btn("Làm mới", async (_, _) => await RefreshAsync(), true, 110);

        var topBar = UiKit.Row(
            new Label { Text = "Lọc:", AutoSize = true, Margin = new Padding(0, 6, 6, 0) },
            _searchBox,
            _unsignedOnly,
            _btnRefresh);

        _summary = new Label { Text = "Đang tải danh sách khởi động…", Dock = DockStyle.Top, Height = 24, ForeColor = Color.DimGray };
        _lv = UiKit.List(("Loại", 105), ("Tên", 170), ("Chữ ký số", 175), ("Vị trí", 220), ("Lệnh / Đường dẫn", 290));
        _lv.SelectedIndexChanged += (_, _) => UpdateButtons();
        _lv.DoubleClick += (_, _) =>
        {
            if (Selected is not { } e) return;
            MessageBox.Show(this, $"Loại: {e.Kind}\nTên: {e.Name}\nVị trí: {e.Location}\nChữ ký số: {(e.Signed ? "Hợp lệ (" + (e.Signer ?? "?") + ")" : "CHƯA KÝ SỐ")}\nLệnh: {e.Command}\nFile: {e.ExePath ?? "(không rõ)"}", "Chi tiết mục khởi động");
        };

        _btnDelete = UiKit.Btn("Xóa mục chọn (có backup)", (_, _) => DeleteSelected(), true, 200);
        _btnDelete.BackColor = Color.Firebrick;
        _btnDelete.FlatAppearance.BorderColor = Color.Firebrick;
        _btnOpenDir = UiKit.Btn("Mở thư mục", (_, _) => OpenDir(), false, 130);
        var btnClose = UiKit.Btn("Đóng", (_, _) => Close(), false, 95);
        var bottomBar = UiKit.Row(_btnDelete, _btnOpenDir, btnClose);
        bottomBar.Dock = DockStyle.Bottom;

        Controls.Add(_lv);
        Controls.Add(bottomBar);
        Controls.Add(_summary);
        Controls.Add(topBar);

        UpdateButtons();
        Shown += async (_, _) => await RefreshAsync();
    }

    private AutorunEntry? Selected => _lv.SelectedItems.Count > 0 ? _lv.SelectedItems[0].Tag as AutorunEntry : null;

    private void UpdateButtons()
    {
        var e = Selected;
        _btnDelete.Enabled = e != null;
        _btnOpenDir.Enabled = e != null && !string.IsNullOrEmpty(e.ExePath) && File.Exists(e.ExePath);
    }

    private async Task RefreshAsync()
    {
        _btnRefresh.Enabled = false;
        Cursor = Cursors.WaitCursor;
        try
        {
            _all = await Task.Run(() => AutorunManager.ListAll());
            ApplyFilter();
        }
        finally { Cursor = Cursors.Default; _btnRefresh.Enabled = true; }
    }

    private void ApplyFilter()
    {
        var q = _searchBox.Text.Trim();
        bool uOnly = _unsignedOnly.Checked;
        _lv.BeginUpdate();
        _lv.Items.Clear();
        int shown = 0, unsignedCount = 0;

        foreach (var e in _all)
        {
            if (!e.Signed) unsignedCount++;
            if (uOnly && e.Signed) continue;
            if (!string.IsNullOrEmpty(q))
            {
                bool hit = e.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || e.Command.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || e.Location.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || (e.Signer?.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!hit) continue;
            }
            var sig = e.Signed ? "✔ " + (string.IsNullOrWhiteSpace(e.Signer) ? "Đã ký số" : e.Signer) : "✘ CHƯA KÝ SỐ";
            var it = new ListViewItem(new[] { e.Kind, e.Name, sig, e.Location, e.Command }) { Tag = e };
            if (!e.Signed) it.ForeColor = Color.DarkOrange;
            _lv.Items.Add(it);
            shown++;
        }
        _lv.EndUpdate();
        _summary.Text = $"Hiển thị {shown}/{_all.Count} mục khởi động  •  Chưa ký số: {unsignedCount}";
        UpdateButtons();
    }

    private void DeleteSelected()
    {
        if (Selected is not { } e) return;
        if (MessageBox.Show(this, $"Xóa mục khởi động:\n[{e.Kind}] {e.Name}\n{e.Command}\n\n(Sẽ sao lưu trước vào RegistryBackup/Quarantine)", "Xác nhận xóa", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
            return;
        var res = AutorunManager.DeleteEntry(e, _app.Quarantine.RegBackupDir);
        MessageBox.Show(this, res.Message, "Quản lý Khởi động", MessageBoxButtons.OK, res.Success ? MessageBoxIcon.Information : MessageBoxIcon.Error);
        if (res.Success) _ = RefreshAsync();
    }

    private void OpenDir()
    {
        if (Selected is not { } e || string.IsNullOrEmpty(e.ExePath) || !File.Exists(e.ExePath)) return;
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{e.ExePath}\"") { UseShellExecute = true });
    }
}
