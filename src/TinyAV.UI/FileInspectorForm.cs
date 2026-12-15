using System.Diagnostics;
using System.Drawing;
using System.Security.Cryptography;
using TinyAV.Core;
using TinyAV.Core.Cloud;
using TinyAV.Core.Db;
using TinyAV.Core.Scanners;

namespace TinyAV.UI;

public sealed class FileInspectorForm : Form
{
    private readonly AppServices _app;
    private readonly TextBox _pathBox;
    private readonly TextBox _infoBox;
    private readonly Button _btnVt, _btnCopySha, _btnOpenDir;
    private string? _lastSha256;

    public FileInspectorForm(AppServices app)
    {
        _app = app;
        Text = "Soi nhanh File (File Inspector / Sigcheck Mini)";
        Size = new Size(780, 500);
        MinimumSize = new Size(640, 420);
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Segoe UI", 9.5f);
        BackColor = UiKit.Bg;
        Padding = new Padding(14);
        AllowDrop = true;

        _pathBox = new TextBox { Width = 540, ReadOnly = true };
        var btnBrowse = UiKit.Btn("Chọn file…", (_, _) => BrowseFile(), true, 120);
        var topRow = UiKit.Row(new Label { Text = "File:", AutoSize = true, Margin = new Padding(0, 6, 6, 0) }, _pathBox, btnBrowse);

        var hint = new Label
        {
            Text = "Mẹo: Kéo-thả bất kỳ file nào vào cửa sổ này để xem MD5, SHA-1, SHA-256, Entropy, Chữ ký số & kiểm tra DB.",
            Dock = DockStyle.Top,
            Height = 24,
            ForeColor = Color.DimGray
        };

        _infoBox = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            Dock = DockStyle.Fill,
            ScrollBars = ScrollBars.Vertical,
            BackColor = Color.White,
            Font = new Font("Consolas", 9.5f),
            BorderStyle = BorderStyle.FixedSingle
        };

        _btnVt = UiKit.Btn("Tra VirusTotal", async (_, _) => await LookupVtAsync(), false, 145);
        _btnCopySha = UiKit.Btn("Copy SHA-256", (_, _) => { if (!string.IsNullOrEmpty(_lastSha256)) { Clipboard.SetText(_lastSha256); } }, false, 130);
        _btnOpenDir = UiKit.Btn("Mở thư mục", (_, _) => { if (File.Exists(_pathBox.Text)) Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{_pathBox.Text}\"") { UseShellExecute = true }); }, false, 120);
        var btnClose = UiKit.Btn("Đóng", (_, _) => Close(), false, 95);
        _btnVt.Enabled = _btnCopySha.Enabled = _btnOpenDir.Enabled = false;

        var bottom = UiKit.Row(_btnVt, _btnCopySha, _btnOpenDir, btnClose);
        bottom.Dock = DockStyle.Bottom;

        Controls.Add(_infoBox);
        Controls.Add(bottom);
        Controls.Add(hint);
        Controls.Add(topRow);

        DragEnter += (_, e) => { if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true) e.Effect = DragDropEffects.Copy; };
        DragDrop += async (_, e) =>
        {
            if (e.Data?.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0 && File.Exists(files[0]))
                await InspectAsync(files[0]);
        };
    }

    private async void BrowseFile()
    {
        using var dlg = new OpenFileDialog { Title = "Chọn file cần soi thông tin" };
        if (dlg.ShowDialog(this) == DialogResult.OK)
            await InspectAsync(dlg.FileName);
    }

    private async Task InspectAsync(string path)
    {
        _pathBox.Text = path;
        _infoBox.Text = "Đang tính hash, entropy, chữ ký số và đối chiếu DB…";
        Cursor = Cursors.WaitCursor;
        _btnVt.Enabled = _btnCopySha.Enabled = _btnOpenDir.Enabled = false;

        try
        {
            var report = await Task.Run(() =>
            {
                var fi = new FileInfo(path);
                byte[] md5B, sha1B, sha256B;
                double entropy;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var md5 = MD5.Create())
                using (var sha1 = SHA1.Create())
                using (var sha256 = SHA256.Create())
                {
                    md5B = md5.ComputeHash(fs);
                    fs.Position = 0;
                    sha1B = sha1.ComputeHash(fs);
                    fs.Position = 0;
                    sha256B = sha256.ComputeHash(fs);
                    fs.Position = 0;
                    entropy = ComputeEntropy(fs);
                }

                string md5Hex = ToHex(md5B);
                string sha1Hex = ToHex(sha1B);
                string sha256Hex = ToHex(sha256B);
                var (signed, signer) = SignatureVerifier.Verify(path);

                string dbStatus = "Chưa có DB local";
                var sq = Path.Combine(_app.DbDir, "threat_hashes.sqlite");
                if (File.Exists(sq))
                {
                    using var db = new ThreatDb(sq, Path.Combine(_app.DbDir, "bloom.bin"));
                    var hit = db.Lookup(sha256B) ?? db.LookupMd5(md5B, fi.Length);
                    dbStatus = hit != null ? $"ĐỘC HẠI ({hit.Source}: {hit.Family ?? "Unknown"})" : "Không khớp hash độc hại trong DB local";
                }

                AppLog.Info($"FileInspector: {path} | size={fi.Length} | sha256={sha256Hex} | md5={md5Hex} | entropy={entropy:F2} | signed={signed} ({signer ?? "-"}) | db={dbStatus}");
                return (fi.Length, md5Hex, sha1Hex, sha256Hex, entropy, signed, signer, dbStatus);
            });

            _lastSha256 = report.sha256Hex;
            _infoBox.Text =
                $"Đường dẫn : {path}\r\n" +
                $"Kích thước: {report.Length:N0} bytes\r\n" +
                $"Entropy   : {report.entropy:F2} / 8.00 {(report.entropy >= 7.2 ? "(cao — có thể bị pack/mã hóa)" : "")}\r\n" +
                $"Chữ ký số : {(report.signed ? "✔ Hợp lệ — " + (report.signer ?? "?") : "✘ Không có chữ ký số hợp lệ")}\r\n" +
                $"DB Local  : {report.dbStatus}\r\n" +
                $"\r\n" +
                $"MD5       : {report.md5Hex}\r\n" +
                $"SHA-1     : {report.sha1Hex}\r\n" +
                $"SHA-256   : {report.sha256Hex}\r\n";

            _btnVt.Enabled = _btnCopySha.Enabled = _btnOpenDir.Enabled = true;
        }
        catch (Exception ex)
        {
            AppLog.Error("FileInspector", ex);
            _infoBox.Text = "Lỗi đọc file: " + ex.Message;
        }
        finally { Cursor = Cursors.Default; }
    }

    private async Task LookupVtAsync()
    {
        if (string.IsNullOrEmpty(_lastSha256)) return;
        var keys = CloudKeys.Load(_app.BaseDir);
        var vtKey = keys.KeyFor("VirusTotal");
        var webUrl = $"https://www.virustotal.com/gui/file/{_lastSha256}";

        if (string.IsNullOrWhiteSpace(vtKey))
        {
            if (MessageBox.Show(this, $"Chưa lưu VirusTotal API key trong Cài đặt.\nMở trang VirusTotal trên trình duyệt?\n\nSHA-256: {_lastSha256}", "Tra VirusTotal", MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
                Process.Start(new ProcessStartInfo(webUrl) { UseShellExecute = true });
            return;
        }

        Cursor = Cursors.WaitCursor;
        _btnVt.Enabled = false;
        try
        {
            var v = await Task.Run(() => new VirusTotalProvider(vtKey).LookupAsync(_lastSha256!, CancellationToken.None));
            AppLog.Info($"FileInspector VT: {_lastSha256} -> {v}");
            var msg = v.Error != null ? $"Lỗi: {v.Error}" : $"Kết quả: {v}\nEngines: {(v.Engines.Count > 0 ? string.Join(", ", v.Engines) : "(không phát hiện)")}";
            if (MessageBox.Show(this, $"{msg}\n\nMở trang VirusTotal trên trình duyệt?", "Tra VirusTotal", MessageBoxButtons.YesNo, v.IsMalicious ? MessageBoxIcon.Warning : MessageBoxIcon.Information) == DialogResult.Yes)
                Process.Start(new ProcessStartInfo(webUrl) { UseShellExecute = true });
        }
        finally { Cursor = Cursors.Default; _btnVt.Enabled = true; }
    }

    private static string ToHex(byte[] b) => BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();

    private static double ComputeEntropy(Stream s)
    {
        var counts = new long[256];
        var buf = new byte[65536];
        long total = 0;
        int n;
        while ((n = s.Read(buf, 0, buf.Length)) > 0 && total < 2 * 1024 * 1024)
        {
            for (int i = 0; i < n; i++) counts[buf[i]]++;
            total += n;
        }
        if (total == 0) return 0;
        double e = 0;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] / (double)total;
            e -= p * Math.Log(p, 2);
        }
        return e;
    }
}
