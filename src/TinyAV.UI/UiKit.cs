using System.Drawing;

namespace TinyAV.UI;

/// <summary>Helper dựng control theo phong cách phẳng, tối giản.</summary>
static class UiKit
{
    public static readonly Color Side = Color.FromArgb(32, 36, 44);
    public static readonly Color SideHot = Color.FromArgb(52, 58, 70);
    public static readonly Color Accent = Color.FromArgb(0, 120, 212);
    public static readonly Color Bg = Color.FromArgb(246, 247, 249);

    public static Button Btn(string text, EventHandler onClick, bool primary = false, int w = 150, int h = 34)
    {
        var b = new Button { Text = text, Width = w, Height = h, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand,
            BackColor = primary ? Accent : Color.White, ForeColor = primary ? Color.White : Color.Black, Margin = new Padding(0, 0, 8, 0) };
        b.FlatAppearance.BorderColor = primary ? Accent : Color.Silver;
        b.Click += onClick;
        return b;
    }

    public static ListView List(params (string Name, int Width)[] cols)
    {
        var lv = new ListView { View = View.Details, FullRowSelect = true, GridLines = false, Dock = DockStyle.Fill, HideSelection = false, BorderStyle = BorderStyle.FixedSingle };
        foreach (var (n, w) in cols) lv.Columns.Add(n, w);
        return lv;
    }

    public static Label Title(string t) => new Label { Text = t, Font = new Font("Segoe UI", 16f, FontStyle.Bold), AutoSize = true, Dock = DockStyle.Top, Padding = new Padding(0, 0, 0, 8) };

    public static FlowLayoutPanel Row(params Control[] c)
    {
        var f = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Top, WrapContents = false, Padding = new Padding(0, 4, 0, 4) };
        f.Controls.AddRange(c); return f;
    }
}
