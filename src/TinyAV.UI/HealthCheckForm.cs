using System.Drawing;
using TinyAV.Core.Repair;

namespace TinyAV.UI;

public sealed class HealthCheckForm : Form
{
    private readonly AppServices _app;
    private readonly ListView _lv;
    private readonly Label _summary;

    public HealthCheckForm(AppServices app)
    {
        _app = app;
        Text = "Kiểm tra sức khỏe bảo mật Windows";
        Size = new Size(760, 440);
        MinimumSize = new Size(640, 380);
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Segoe UI", 9.5f);
        BackColor = UiKit.Bg;
        Padding = new Padding(14);

        _summary = new Label { Dock = DockStyle.Top, Height = 26, Font = new Font("Segoe UI", 10f, FontStyle.Bold) };
        _lv = UiKit.List(("Trạng thái", 110), ("Mục kiểm tra", 230), ("Chi tiết", 380));

        var btnFixAll = UiKit.Btn("Vá tất cả mục lỗi", (_, _) => FixAll(), true, 160);
        var btnRefresh = UiKit.Btn("Kiểm tra lại", (_, _) => RefreshChecks(), false, 130);
        var btnClose = UiKit.Btn("Đóng", (_, _) => Close(), false, 95);
        var bottom = UiKit.Row(btnFixAll, btnRefresh, btnClose);
        bottom.Dock = DockStyle.Bottom;

        Controls.Add(_lv);
        Controls.Add(bottom);
        Controls.Add(_summary);

        RefreshChecks();
    }

    private void RefreshChecks()
    {
        var items = SecurityHealthChecker.CheckAll();
        _lv.Items.Clear();
        int bad = 0;
        foreach (var it in items)
        {
            if (!it.Healthy) bad++;
            var lvi = new ListViewItem(new[] { it.Healthy ? "✔ An toàn" : "✘ Cảnh báo", it.Name, it.Detail })
            {
                Tag = it,
                ForeColor = it.Healthy ? Color.DarkGreen : Color.Firebrick
            };
            _lv.Items.Add(lvi);
        }
        _summary.Text = bad == 0
            ? "✔ Tất cả cấu hình bảo mật Windows đều ổn định."
            : $"⚠ Phát hiện {bad}/{items.Count} cấu hình bảo mật đang bị tắt hoặc yếu.";
        _summary.ForeColor = bad == 0 ? Color.DarkGreen : Color.Firebrick;
    }

    private void FixAll()
    {
        var badItems = _lv.Items.Cast<ListViewItem>()
            .Select(i => i.Tag as HealthCheckItem)
            .Where(i => i != null && !i.Healthy)
            .ToList();
        if (badItems.Count == 0) { MessageBox.Show(this, "Không có mục lỗi nào cần vá.", "Kiểm tra bảo mật"); return; }
        var msgs = new List<string>();
        foreach (var it in badItems)
        {
            var r = SecurityHealthChecker.Fix(it!.Id, _app.Quarantine.RegBackupDir);
            msgs.Add($"{(r.Success ? "✔" : "✘")} {it.Name}: {r.Message}");
        }
        MessageBox.Show(this, string.Join("\n", msgs), "Kết quả vá bảo mật");
        RefreshChecks();
    }
}
