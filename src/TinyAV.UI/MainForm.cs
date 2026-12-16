using System.Drawing;
using TinyAV.Core.Models;
using TinyAV.Core.Repair;
using TinyAV.Core.Scanners;

namespace TinyAV.UI;

public sealed class MainForm : Form
{
    private readonly AppServices _app;
    private readonly Panel[] _pages = new Panel[4];
    private readonly Button[] _nav = new Button[4];
    private readonly Watcher _watcher;
    private readonly TinyAV.Core.Behavior.EtwBehaviorMonitor _behavior;
    private readonly TinyAV.Core.Behavior.CanaryGuard _canary;
    private readonly NotifyIcon _tray = new() { Text = "TinyAV" };
    private readonly List<Detection> _pending = new();
    private Label _guardBadge = null!;
    private bool _allowExit;

    // Scan page
    private ListView _results = null!;
    private Label _status = null!;
    private ProgressBar _bar = null!;
    private Button _btnQuick = null!, _btnCustom = null!, _btnUsb = null!, _btnCancel = null!, _btnClean = null!, _btnIgnore = null!, _btnReport = null!;
    private CancellationTokenSource? _cts;
    private ScanOrchestrator? _running;
    private List<Detection> _found = new();
    private long _lastFilesChecked;
    private TimeSpan _lastElapsed;
    private string _lastScanTitle = "Quick Scan";
    private readonly System.Windows.Forms.Timer _tick = new() { Interval = 300 };
    private readonly System.Windows.Forms.Timer _dbAutoTimer = new() { Interval = 3600_000 };
    private string _currentModule = "";

    // Quarantine page
    private ListView _quar = null!, _excl = null!;

    // Repair page
    private CheckedListBox _repairChecks = null!;
    private ComboBox _drives = null!;
    private TextBox _log = null!;

    // Settings page
    private Label _dbLabel = null!;
    private CheckBox _watchChk = null!;
    private TextBox _urlBox = null!, _shaBox = null!;

    public MainForm(AppServices app, bool startInTray = false)
    {
        _app = app;
        Text = "TinyAV — D32 + AdwCleaner";
        Size = new Size(1060, 680); MinimumSize = new Size(900, 560);
        StartPosition = FormStartPosition.CenterScreen; Font = new Font("Segoe UI", 9.5f); BackColor = UiKit.Bg;
        var appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Shield;
        Icon = appIcon; _tray.Icon = appIcon;
        AllowDrop = true;
        DragEnter += (_, e) => { if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true) e.Effect = DragDropEffects.Copy; };
        DragDrop += (_, e) =>
        {
            if (_running != null || e.Data?.GetData(DataFormats.FileDrop) is not string[] dropped || dropped.Length == 0) return;
            ShowPage(0);
            StartScan(dropped);
        };

        var side = new Panel { Dock = DockStyle.Left, Width = 205, BackColor = UiKit.Side };
        var brandHost = new Panel { Dock = DockStyle.Top, Height = 78, Padding = new Padding(0, 10, 0, 6) };
        var brand = new Label { Text = "TinyAV", ForeColor = Color.White, Font = new Font("Segoe UI", 18f, FontStyle.Bold), Dock = DockStyle.Top, Height = 36, TextAlign = ContentAlignment.MiddleCenter };
        var subBrand = new Label { Text = "D32 • AdwCleaner", ForeColor = Color.FromArgb(148, 163, 184), Font = new Font("Segoe UI", 8.5f), Dock = DockStyle.Top, Height = 20, TextAlign = ContentAlignment.MiddleCenter };
        brandHost.Controls.Add(subBrand); brandHost.Controls.Add(brand);
        _guardBadge = new Label { Dock = DockStyle.Bottom, Height = 46, ForeColor = Color.FromArgb(148, 163, 184), Font = new Font("Segoe UI", 8f), Padding = new Padding(14, 4, 8, 8), TextAlign = ContentAlignment.BottomLeft };
        var names = new[] { "🛡  Quét", "📦  Cách ly && Loại trừ", "🔧  Cứu hộ hệ thống", "⚙  Cài đặt && DB" };
        var navPanel = new Panel { Dock = DockStyle.Fill };
        for (int i = names.Length - 1; i >= 0; i--)
        {
            int idx = i;
            var b = new Button { Text = names[i], Dock = DockStyle.Top, Height = 50, FlatStyle = FlatStyle.Flat, ForeColor = Color.White, BackColor = UiKit.Side, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(14, 0, 0, 0), Cursor = Cursors.Hand };
            b.FlatAppearance.BorderSize = 0; b.FlatAppearance.MouseOverBackColor = UiKit.SideHot;
            b.Click += (_, _) => ShowPage(idx);
            _nav[i] = b; navPanel.Controls.Add(b);
        }
        side.Controls.Add(navPanel); side.Controls.Add(_guardBadge); side.Controls.Add(brandHost);

        var host = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20) };
        _pages[0] = BuildScanPage(); _pages[1] = BuildQuarantinePage(); _pages[2] = BuildRepairPage(); _pages[3] = BuildSettingsPage();
        foreach (var p in _pages) { p.Dock = DockStyle.Fill; host.Controls.Add(p); }
        Controls.Add(host); Controls.Add(side);

        _tick.Tick += (_, _) => UpdateProgress();
        _watcher = new Watcher(_app);
        _watcher.Detected += d => BeginInvoke(new Action(() => OnWatcherDetected(d)));
        _behavior = new TinyAV.Core.Behavior.EtwBehaviorMonitor(_app.Whitelist);
        _behavior.Detected += d => BeginInvoke(new Action(() => OnWatcherDetected(d)));
        _canary = new TinyAV.Core.Behavior.CanaryGuard(null, _app.Whitelist) { AutoSuspend = true };
        _canary.Detected += d => BeginInvoke(new Action(() => OnWatcherDetected(d)));
        _tray.Visible = true;
        var trayMenu = new ContextMenuStrip();
        trayMenu.Items.Add("Mở TinyAV", null, (_, _) => { Show(); WindowState = FormWindowState.Normal; ShowInTaskbar = true; Activate(); });
        trayMenu.Items.Add("⚡ Quick Scan", null, (_, _) => { Show(); WindowState = FormWindowState.Normal; ShowInTaskbar = true; ShowPage(0); StartScan(null); });
        trayMenu.Items.Add("Tiến trình & Mạng…", null, (_, _) => { Show(); WindowState = FormWindowState.Normal; ShowInTaskbar = true; OpenProcessNetViewer(); });
        trayMenu.Items.Add("Thoát", null, (_, _) => { _allowExit = true; Close(); });
        _tray.ContextMenuStrip = trayMenu;
        _tray.BalloonTipClicked += (_, _) => { ShowPage(0); Show(); WindowState = FormWindowState.Normal; ShowInTaskbar = true; Activate(); };
        _tray.DoubleClick += (_, _) => { Show(); WindowState = FormWindowState.Normal; ShowInTaskbar = true; Activate(); };

        ShowPage(0);
        Load += async (_, _) =>
        {
            if (_app.Settings.WatcherEnabled) _watchChk.Checked = true;
            if (_app.Settings.BehaviorMonitor) _behavior.Start();
            if (_app.Settings.CanaryGuard) _canary.Start();
            if (_app.Settings.StartWithWindows) ShellIntegration.SetStartup(Application.ExecutablePath, true); // tự khôi phục/cập nhật đường dẫn nếu di chuyển thư mục portable
            UpdateGuardBadge();
            _dbAutoTimer.Tick += async (_, _) => { await AutoUpdateDbIfDueAsync(); ScheduledScanIfDue(); };
            _dbAutoTimer.Start();
            await Task.Delay(5000);
            await AutoUpdateDbIfDueAsync();
            ScheduledScanIfDue();
        };
        if (startInTray)
        {
            WindowState = FormWindowState.Minimized;
            ShowInTaskbar = false;
            Shown += (_, _) => Hide();
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_allowExit && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            ShowInTaskbar = false;
            Hide();
            _tray.ShowBalloonTip(2500, "TinyAV", "TinyAV vẫn đang chạy ngầm ở khay hệ thống (chuột phải icon → Thoát để đóng hẳn).", ToolTipIcon.Info);
            return;
        }
        base.OnFormClosing(e);
    }

    protected override void OnFormClosed(FormClosedEventArgs e) { _watcher.Dispose(); _behavior.Dispose(); _canary.Dispose(); _tray.Visible = false; _tray.Dispose(); base.OnFormClosed(e); }

    public void GoToPage(int i) => ShowPage(i);
    public void ScanTargetPath(string path) { ShowPage(0); StartScan(new[] { path }); }

    private void ShowPage(int i)
    {
        for (int k = 0; k < _pages.Length; k++) { _pages[k].Visible = k == i; _nav[k].BackColor = k == i ? UiKit.Accent : UiKit.Side; }
        if (i == 1) RefreshQuarantine();
        if (i == 2) RefreshDrives();
        if (i == 3) _dbLabel.Text = _app.DbVersionText();
    }

    // ===================== Page 1: Scan =====================
    private Panel BuildScanPage()
    {
        var p = new Panel();
        _btnQuick = UiKit.Btn("⚡ Quick Scan", (_, _) => StartScan(null), true, 160, 44);
        _btnCustom = UiKit.Btn("Custom Scan…", (_, _) => ChooseAndScan(), false, 140, 44);
        _btnUsb = UiKit.Btn("USB Scan", (_, _) => UsbScan(), false, 120, 44);
        _btnCancel = UiKit.Btn("Dừng", (_, _) => _cts?.Cancel(), false, 80, 44); _btnCancel.Enabled = false;
        var btnLog = UiKit.Btn("Xem log", (_, _) => OpenLog(), false, 90, 44);
        _status = new Label { Text = "Sẵn sàng. Quick Scan kiểm tra Persistence, Browser, thư mục nóng và USB (~15s) — hoặc kéo thả file/thư mục vào đây.", AutoSize = true, Margin = new Padding(0, 6, 0, 6) };
        _bar = new ProgressBar { Dock = DockStyle.Top, Height = 10, Style = ProgressBarStyle.Continuous };
        _results = UiKit.List(("Mức độ", 90), ("Phát hiện", 220), ("Đối tượng", 380), ("Chi tiết", 260));
        _results.CheckBoxes = true;
        _results.DoubleClick += (_, _) =>
        {
            if (_results.SelectedItems.Count == 0 || _results.SelectedItems[0].Tag is not Detection d) return;
            MessageBox.Show(this, $"Mức độ: {d.Severity}\nLoại: {d.Kind}\nTên: {d.Name}\nĐối tượng: {d.Target}\nChi tiết: {d.Detail ?? "(không)"}\nSHA-256: {d.Sha256 ?? "(không)"}", "Chi tiết phát hiện", MessageBoxButtons.OK, MessageBoxIcon.Information);
        };
        _btnClean = UiKit.Btn("Cách ly mục đã chọn", (_, _) => CleanSelected(), true, 185);
        _btnIgnore = UiKit.Btn("Bỏ qua (Whitelist)", (_, _) => IgnoreSelected(), false, 165);
        var btnAll = UiKit.Btn("Chọn / Bỏ hết", (_, _) => { bool chk = _results.CheckedItems.Count < _results.Items.Count; foreach (ListViewItem it in _results.Items) it.Checked = chk; }, false, 130);
        _btnReport = UiKit.Btn("Xuất báo cáo HTML", (_, _) => ExportReport(), false, 165);
        _btnClean.Enabled = _btnIgnore.Enabled = _btnReport.Enabled = false;
        var bottom = UiKit.Row(_btnClean, _btnIgnore, btnAll, _btnReport); bottom.Dock = DockStyle.Bottom;
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 0, 0, 6) };
        top.Controls.AddRange(new Control[] { UiKit.Title("Quét hệ thống") });
        var btns = UiKit.Row(_btnQuick, _btnCustom, _btnUsb, _btnCancel, btnLog);
        var statusHost = new Panel { Dock = DockStyle.Top, Height = 34 }; statusHost.Controls.Add(_status);
        // Thứ tự add ngược (Dock): Fill trước, rồi các Top/Bottom
        p.Controls.Add(_results); p.Controls.Add(bottom);
        p.Controls.Add(_bar); p.Controls.Add(statusHost); p.Controls.Add(btns); p.Controls.Add(top);
        return p;
    }

    private void ChooseAndScan()
    {
        using var dlg = new FolderBrowserDialog { Description = "Chọn thư mục/ổ đĩa cần quét" };
        if (dlg.ShowDialog(this) == DialogResult.OK) StartScan(new[] { dlg.SelectedPath });
    }

    private void UsbScan()
    {
        var drives = ScanOrchestrator.RemovableDrives().ToArray();
        if (drives.Length == 0) { MessageBox.Show(this, "Không thấy ổ đĩa rời nào.", "USB Scan"); return; }
        StartScan(drives);
    }

    private async void StartScan(string[]? roots)
    {
        if (_running != null) return;
        SetScanning(true);
        _results.Items.Clear(); _found = new();
        var (orch, db) = _app.CreateOrchestrator();
        _running = orch; _cts = new CancellationTokenSource();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        TinyAV.Core.AppLog.Info(roots == null ? "Quick Scan bắt đầu" : "Quét bắt đầu: " + string.Join("; ", roots));
        orch.Progress += s => { _currentModule = s; TinyAV.Core.AppLog.Info("  module/thư mục: " + s); };
        _bar.Style = ProgressBarStyle.Marquee; _tick.Start();
        bool quick = roots == null;
        var targets = quick ? ScanOrchestrator.QuickTargets() : roots!.Select(r => new ScanTarget(r)).ToList();
        var proc = System.Diagnostics.Process.GetCurrentProcess();
        var prevPriority = proc.PriorityClass;
        if (_app.Settings.LowCpuMode) try { proc.PriorityClass = System.Diagnostics.ProcessPriorityClass.BelowNormal; } catch { }
        try
        {
            _found = await Task.Run(() => orch.ScanPaths(targets, quick, quick, _cts.Token));
            if (_app.Settings.CloudVerify)
            {
                var cv = new TinyAV.Core.Cloud.CloudVerifier(TinyAV.Core.Cloud.CloudKeys.Load(_app.BaseDir), _app.BaseDir);
                if (cv.Enabled)
                {
                    _currentModule = "Xác minh cloud (" + cv.ProviderName + ", chỉ gửi SHA-256)";
                    var before = _found.Count; var ct = _cts.Token;
                    _found = await Task.Run(() => cv.Refine(_found, null, ct));
                    TinyAV.Core.AppLog.Info($"Cloud: {cv.LookupsThisRun} lượt tra, {before} → {_found.Count} phát hiện");
                }
            }
            TinyAV.Core.AppLog.Detections(_found);
            TinyAV.Core.AppLog.Info($"Hoàn tất: {orch.FilesChecked} file, {sw.Elapsed.TotalSeconds:F1}s, {_found.Count} phát hiện");
            _lastFilesChecked = orch.FilesChecked; _lastElapsed = sw.Elapsed; _lastScanTitle = quick ? "Quick Scan" : string.Join("; ", roots!);
            ShowResults();
            _status.Text = $"Hoàn tất: {orch.FilesChecked:N0} file trong {sw.Elapsed.TotalSeconds:F1}s — {_found.Count} phát hiện.";
        }
        catch (OperationCanceledException) { TinyAV.Core.AppLog.Warn("Quét bị dừng bởi người dùng"); _status.Text = "Đã dừng quét."; }
        catch (Exception ex) { TinyAV.Core.AppLog.Error("Lỗi khi quét", ex); _status.Text = "Lỗi: " + ex.Message; }
        finally { if (_app.Settings.LowCpuMode) try { proc.PriorityClass = prevPriority; } catch { } _tick.Stop(); _bar.Style = ProgressBarStyle.Continuous; _bar.Value = 0; try { db.Dispose(); } catch (Exception ex) { TinyAV.Core.AppLog.Error("Dispose DB", ex); } _running = null; SetScanning(false); }
    }

    private static void OpenLog()
    {
        var f = TinyAV.Core.AppLog.CurrentFile;
        if (!File.Exists(f)) { MessageBox.Show("Chưa có log hôm nay.", "TinyAV"); return; }
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(f) { UseShellExecute = true });
    }

    private void UpdateProgress()
    {
        if (_running != null) _status.Text = $"Đang quét: {_currentModule}  —  đã kiểm tra {_running.FilesChecked:N0} file";
    }

    private void SetScanning(bool on)
    {
        _btnQuick.Enabled = _btnCustom.Enabled = _btnUsb.Enabled = !on; _btnCancel.Enabled = on;
        _btnClean.Enabled = _btnIgnore.Enabled = !on && _found.Count > 0;
        _btnReport.Enabled = !on && _lastFilesChecked > 0;
    }

    private void ExportReport()
    {
        var path = Path.Combine(TinyAV.Core.AppLog.Dir, "reports", $"report_{DateTime.Now:yyyyMMdd_HHmmss}.html");
        TinyAV.Core.Reporting.ReportExporter.ExportHtml(path, _lastScanTitle, _lastFilesChecked, _lastElapsed, _found);
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path) { UseShellExecute = true });
    }

    private void ShowResults()
    {
        _results.BeginUpdate();
        foreach (var d in _found)
        {
            var it = new ListViewItem(new[] { d.Severity.ToString(), d.Name, d.Target, d.Detail ?? "" }) { Tag = d,
                Checked = d.Severity >= Severity.Warning,
                ForeColor = d.Severity == Severity.Critical ? Color.Firebrick : d.Severity == Severity.Warning ? Color.DarkOrange : Color.DimGray };
            _results.Items.Add(it);
        }
        _results.EndUpdate();
    }

    private IEnumerable<Detection> Checked() => _results.CheckedItems.Cast<ListViewItem>().Select(i => (Detection)i.Tag!);

    private void CleanSelected()
    {
        var sel = Checked().ToList();
        if (sel.Count == 0) { MessageBox.Show(this, "Hãy tick các mục cần cách ly.", "TinyAV"); return; }
        if (MessageBox.Show(this, $"Cách ly {sel.Count} mục? Có thể Restore trong tab Cách ly.", "Xác nhận", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        int ok = 0; var skipped = new List<string>();
        foreach (var d in sel)
        {
            if (Remediator.CanHandle(d))
            {
                var rr = new Remediator(_app.Quarantine.RegBackupDir).Fix(d);
                if (rr.Success) { ok++; RemoveRow(d); } else skipped.Add($"{d.Name}: {rr.Message}");
                continue;
            }
            if (!File.Exists(d.Target)) { skipped.Add($"{d.Name}: {d.Target} (Registry/Task/Policy — xử lý thủ công hoặc tab Cứu hộ)"); continue; }
            try { _app.Quarantine.Quarantine(d.Target, d.Name); ok++; RemoveRow(d); }
            catch (Exception ex) { skipped.Add($"{d.Target}: {ex.Message}"); }
        }
        _status.Text = $"Đã cách ly {ok} mục." + (skipped.Count > 0 ? $" Bỏ qua {skipped.Count}." : "");
        if (skipped.Count > 0) MessageBox.Show(this, string.Join("\n", skipped.Take(15)), "Không cách ly được", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void IgnoreSelected()
    {
        foreach (var d in Checked().ToList())
        {
            if (d.Sha256 != null) _app.Whitelist.AddHash(d.Sha256); else if (File.Exists(d.Target)) _app.Whitelist.AddPath(d.Target);
            RemoveRow(d);
        }
    }

    private void RemoveRow(Detection d)
    {
        foreach (ListViewItem it in _results.Items) if (ReferenceEquals(it.Tag, d)) { _results.Items.Remove(it); break; }
    }

    // ===================== Page 2: Quarantine & Exclusions =====================
    private Panel BuildQuarantinePage()
    {
        var p = new Panel();
        _quar = UiKit.List(("Phát hiện", 170), ("Đường dẫn gốc", 420), ("Thời gian", 150), ("ID", 60));
        _quar.MultiSelect = false;
        var qBtns = UiKit.Row(UiKit.Btn("Restore", (_, _) => RestoreSel(), true, 110), UiKit.Btn("Xóa vĩnh viễn", (_, _) => DeleteSel(), false, 130), UiKit.Btn("Shred file…", (_, _) => ShredFileDialog(), false, 120));
        _excl = UiKit.List(("Loại trừ (hỗ trợ * và **)", 600));
        var eBtns = UiKit.Row(UiKit.Btn("Thêm thư mục…", (_, _) => AddExcl(), false, 150), UiKit.Btn("Gỡ", (_, _) => RemoveExcl(), false, 80));

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 230 };
        var qHost = new Panel { Dock = DockStyle.Fill }; qHost.Controls.Add(_quar); qHost.Controls.Add(qBtns); qHost.Controls.Add(UiKit.Title("Khu cách ly"));
        var eHost = new Panel { Dock = DockStyle.Fill }; eHost.Controls.Add(_excl); eHost.Controls.Add(eBtns);
        var eTitle = new Label { Text = "Whitelist / Exclusions (vd: D:\\code\\**)", Font = new Font("Segoe UI", 11f, FontStyle.Bold), Dock = DockStyle.Top, Height = 28 };
        eHost.Controls.Add(eTitle); eTitle.BringToFront(); 
        // Dock order: Fill phải ở dưới cùng của z-order
        foreach (var h in new[] { qHost, eHost }) { var fill = h.Controls.OfType<ListView>().First(); fill.BringToFront(); }
        split.Panel1.Controls.Add(qHost); split.Panel2.Controls.Add(eHost);
        p.Controls.Add(split);
        return p;
    }

    private void RefreshQuarantine()
    {
        _quar.Items.Clear();
        foreach (var i in _app.Quarantine.List())
            _quar.Items.Add(new ListViewItem(new[] { i.DetectionName, i.OriginalPath, i.QuarantinedAt.ToString("yyyy-MM-dd HH:mm"), i.Id.Substring(0, 8) }) { Tag = i.Id });
        _excl.Items.Clear();
        foreach (var e in _app.Whitelist.Data.PathExclusions) _excl.Items.Add(new ListViewItem(e));
    }

    private string? SelQuarId() => _quar.SelectedItems.Count == 0 ? null : (string)_quar.SelectedItems[0].Tag!;

    private void RestoreSel()
    {
        var id = SelQuarId(); if (id == null) return;
        try { var path = _app.Quarantine.Restore(id); MessageBox.Show(this, "Đã khôi phục và thêm vào whitelist:\n" + path, "Restore"); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Restore thất bại", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        RefreshQuarantine();
    }

    private void DeleteSel()
    {
        var id = SelQuarId(); if (id == null) return;
        if (MessageBox.Show(this, "Xóa vĩnh viễn file này? Không thể khôi phục.", "Xác nhận", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
        _app.Quarantine.DeletePermanently(id); RefreshQuarantine();
    }

    private void ShredFileDialog()
    {
        using var dlg = new OpenFileDialog { Title = "Chọn file cần xóa vĩnh viễn (ghi đè chống khôi phục)", Multiselect = true };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        if (MessageBox.Show(this, $"Ghi đè dữ liệu và XÓA VĨNH VIỄN {dlg.FileNames.Length} file đã chọn?\n(Không thể khôi phục sau khi xóa!)", "File Shredder", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
            return;
        int ok = 0;
        var errs = new List<string>();
        foreach (var f in dlg.FileNames)
        {
            try { TinyAV.Core.Quarantine.QuarantineManager.ShredFile(f); ok++; }
            catch (Exception ex) { errs.Add($"{Path.GetFileName(f)}: {ex.Message}"); }
        }
        MessageBox.Show(this, $"Đã shred {ok}/{dlg.FileNames.Length} file." + (errs.Count > 0 ? "\n\nLỗi:\n" + string.Join("\n", errs) : ""), "File Shredder");
    }

    private void AddExcl()
    {
        using var dlg = new FolderBrowserDialog { Description = "Chọn thư mục cần loại trừ (code, tool cá nhân)" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        _app.Whitelist.AddPath(dlg.SelectedPath.TrimEnd('\\') + "\\**"); RefreshQuarantine();
    }

    private void RemoveExcl()
    {
        if (_excl.SelectedItems.Count == 0) return;
        _app.Whitelist.RemovePath(_excl.SelectedItems[0].Text); RefreshQuarantine();
    }

    // ===================== Page 3: System Repair =====================
    private static readonly (string Label, Func<SystemRepair, RepairResult> Run, bool Admin)[] Repairs =
    {
        ("Tạo Windows Restore Point (điểm khôi phục hệ thống)", r => r.CreateRestorePoint(), true),
        ("Mở khóa Task Manager / Regedit / CMD", r => r.UnlockTools(), false),
        ("Khôi phục Folder Options & hiện đuôi file", r => r.RestoreFolderOptions(), false),
        ("Sửa Winlogon (Shell / Userinit)", r => r.FixWinlogon(), true),
        ("Reset file Hosts (có backup)", r => r.ResetHosts(), true),
        ("Reset Proxy & Winsock & DNS", r => r.ResetProxy(), true),
        ("Gỡ Browser Policies ép buộc (máy cá nhân)", r => r.RemoveBrowserPolicies(), true),
    };

    private Panel BuildRepairPage()
    {
        var p = new Panel();
        _repairChecks = new CheckedListBox { Dock = DockStyle.Top, Height = 150, CheckOnClick = true, BorderStyle = BorderStyle.FixedSingle };
        foreach (var r in Repairs) _repairChecks.Items.Add(r.Label + (r.Admin ? "  (cần Admin)" : ""));
        _drives = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 120 };
        var runBtn = UiKit.Btn("Chạy mục đã chọn", (_, _) => RunRepairs(), true, 170);
        var usbBtn = UiKit.Btn("Hiện file ẩn USB", (_, _) => RunUsb(), false, 160);
        var rollbackBtn = UiKit.Btn("Rollback Registry…", (_, _) => RollbackRegistry(), false, 165);
        var procNetBtn = UiKit.Btn("Tiến trình && Mạng…", (_, _) => OpenProcessNetViewer(), false, 165);
        var autorunBtn = UiKit.Btn("Quản lý Khởi động…", (_, _) => OpenAutorunManager(), false, 165);
        var healthBtn = UiKit.Btn("Kiểm tra bảo mật…", (_, _) => OpenHealthCheck(), false, 160);
        var inspectBtn = UiKit.Btn("Soi file…", (_, _) => OpenFileInspector(), false, 105);
        var randBtn = UiKit.Btn("Chạy tên ngẫu nhiên", (_, _) => LaunchRandomName(), false, 165);
        var adminBtn = UiKit.Btn("Chạy lại với quyền Admin", (_, _) => Elevate(), false, 210);
        adminBtn.Visible = !Program.IsAdmin();
        _log = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical, BackColor = Color.White, BorderStyle = BorderStyle.FixedSingle };
        var usbRow = UiKit.Row(new Label { Text = "Ổ đĩa:", AutoSize = true, Margin = new Padding(0, 8, 6, 0) }, _drives, usbBtn);
        var toolsRow = UiKit.Row(procNetBtn, autorunBtn, healthBtn, inspectBtn, randBtn, adminBtn);
        p.Controls.Add(_log); p.Controls.Add(toolsRow); p.Controls.Add(UiKit.Row(runBtn, rollbackBtn)); p.Controls.Add(usbRow); p.Controls.Add(_repairChecks);
        p.Controls.Add(UiKit.Title("Cứu hộ hệ thống"));
        _log.BringToFront();
        return p;
    }

    private void RefreshDrives()
    {
        _drives.Items.Clear();
        foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType != DriveType.CDRom && d.DriveType != DriveType.Network))
            _drives.Items.Add(d.Name);
        var rem = DriveInfo.GetDrives().FirstOrDefault(d => d.DriveType == DriveType.Removable && d.IsReady);
        if (rem != null) _drives.SelectedItem = rem.Name; else if (_drives.Items.Count > 0) _drives.SelectedIndex = 0;
    }

    private void RunRepairs()
    {
        if (_repairChecks.CheckedIndices.Count == 0) { Log("Chưa chọn mục nào."); return; }
        var dir = Path.Combine(_app.Quarantine.RegBackupDir); Directory.CreateDirectory(dir);
        var rep = new SystemRepair(dir);
        foreach (int i in _repairChecks.CheckedIndices)
        {
            var (label, run, _) = Repairs[i];
            var r = run(rep);
            Log($"{(r.Success ? "✔" : "✘")} {label}: {(r.Success ? "OK" : r.Message)}");
        }
        Log($"Backup Registry/hosts lưu tại: {dir}");
    }

    private void RunUsb()
    {
        if (_drives.SelectedItem is not string drive) return;
        if (MessageBox.Show(this, $"Gỡ thuộc tính ẩn/hệ thống mọi file trên {drive} và cách ly autorun.inf?", "USB Repair", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        Cursor = Cursors.WaitCursor;
        try { var r = UsbRepair.Repair(drive); Log($"USB {drive}: hiện {r.Unhidden} mục, cách ly {r.AutorunBackedUp} autorun.inf, {r.Errors.Count} lỗi."); foreach (var e in r.Errors.Take(5)) Log("   " + e); }
        finally { Cursor = Cursors.Default; }
    }

    private void RollbackRegistry()
    {
        var dir = _app.Quarantine.RegBackupDir;
        Directory.CreateDirectory(dir);
        using var dlg = new OpenFileDialog
        {
            Title = "Chọn file backup Registry (.json) để khôi phục",
            InitialDirectory = dir,
            Filter = "Registry Backup (*.json)|*.json"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        if (MessageBox.Show(this, $"Khôi phục Registry từ:\n{Path.GetFileName(dlg.FileName)}?", "Rollback Registry", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        try
        {
            RegistryBackup.Rollback(dlg.FileName);
            Log($"✔ Rollback Registry thành công từ: {Path.GetFileName(dlg.FileName)}");
        }
        catch (Exception ex)
        {
            Log($"✘ Rollback thất bại: {ex.Message}");
            MessageBox.Show(this, ex.Message, "Rollback thất bại", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void LaunchRandomName()
    {
        try
        {
            var dir = Path.Combine(Path.GetTempPath(), "tav_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(dir);
            var rndExe = Path.Combine(dir, Guid.NewGuid().ToString("N").Substring(0, 10) + ".exe");
            File.Copy(Application.ExecutablePath, rndExe, true);
            var sq = Path.Combine(Path.GetDirectoryName(Application.ExecutablePath)!, "e_sqlite3.dll");
            if (File.Exists(sq)) File.Copy(sq, Path.Combine(dir, "e_sqlite3.dll"), true);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(rndExe, $"--wait --basedir \"{_app.BaseDir}\"") { UseShellExecute = true });
            Close();
        }
        catch (Exception ex) { Log($"✘ Không thể chạy tên ngẫu nhiên: {ex.Message}"); }
    }

    private void Elevate()
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Application.ExecutablePath, "--wait") { Verb = "runas", UseShellExecute = true });
            Close();
        }
        catch (System.ComponentModel.Win32Exception) { Log("Đã hủy yêu cầu nâng quyền."); }
    }

    private void Log(string s) => _log.AppendText(s + Environment.NewLine);

    // ===================== Page 4: Settings & DB =====================
    private Panel BuildSettingsPage()
    {
        var p = new Panel();
        _dbLabel = new Label { AutoSize = true, Margin = new Padding(0, 8, 12, 0) };
        _urlBox = new TextBox { Width = 520, Text = _app.Settings.UpdateUrl };
        _shaBox = new TextBox { Width = 520, Text = _app.Settings.UpdateSha256 };
        var upd = UiKit.Btn("Update DB", async (_, _) => await UpdateDb(), true, 130);
        var autoUpdChk = new CheckBox { Text = "Tự động cập nhật DB mỗi 24 giờ (lưu tại thư mục ẩn Windows)", AutoSize = true, Checked = _app.Settings.AutoUpdateDb, Margin = new Padding(0, 6, 0, 0) };
        autoUpdChk.CheckedChanged += (_, _) => { _app.Settings.AutoUpdateDb = autoUpdChk.Checked; _app.SaveSettings(); };
        _watchChk = new CheckBox { Text = "Bật User-mode Watcher (giám sát Downloads/Desktop/Temp/AppData + USB mới cắm)", AutoSize = true, Margin = new Padding(0, 14, 0, 0) };
        _watchChk.CheckedChanged += (_, _) => ToggleWatcher();
        var note = new Label { AutoSize = true, ForeColor = Color.DimGray, Text = "Mặc định TẮT để không tốn RAM. Gói DB: file .zip do tinyav-cli db-build --zip tạo ra (kèm SHA-256 để xác minh)." };
        var keys = TinyAV.Core.Cloud.CloudKeys.Load(_app.BaseDir);
        var provBox = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 160 };
        provBox.Items.AddRange(new object[] { "VirusTotal", "MetaDefender", "OpenTIP" }); provBox.SelectedItem = keys.Provider; if (provBox.SelectedIndex < 0) provBox.SelectedIndex = 0;
        var keyBox = new TextBox { Width = 360, UseSystemPasswordChar = true, Text = keys.KeyFor((string)provBox.SelectedItem!) };
        provBox.SelectedIndexChanged += (_, _) => keyBox.Text = keys.KeyFor((string)provBox.SelectedItem!);
        var cloudChk = new CheckBox { Text = "Xác minh phát hiện mơ hồ bằng cloud sau khi quét (chỉ gửi SHA-256, không upload file)", AutoSize = true, Checked = _app.Settings.CloudVerify, Margin = new Padding(0, 10, 0, 0) };
        var amsiChk = new CheckBox { Text = "Bật AMSI Fallback (tận dụng Windows Defender / AV hệ thống khi Hash && YARA bỏ sót)", AutoSize = true, Checked = _app.Settings.AmsiFallback, Margin = new Padding(0, 6, 0, 0) };
        amsiChk.CheckedChanged += (_, _) => { _app.Settings.AmsiFallback = amsiChk.Checked; _app.SaveSettings(); UpdateGuardBadge(); };
        var behChk = new CheckBox { Text = "Bật ETW Behavior Monitor (giám sát tiến trình LOLBin / AppData khởi chạy)", AutoSize = true, Checked = _app.Settings.BehaviorMonitor, Margin = new Padding(0, 6, 0, 0) };
        behChk.CheckedChanged += (_, _) => { _app.Settings.BehaviorMonitor = behChk.Checked; _app.SaveSettings(); if (behChk.Checked) _behavior.Start(); else _behavior.Stop(); UpdateGuardBadge(); };
        var canChk = new CheckBox { Text = "Bật Anti-Ransomware Canary (file mồi bảo vệ Desktop / Documents / Pictures)", AutoSize = true, Checked = _app.Settings.CanaryGuard, Margin = new Padding(0, 6, 0, 0) };
        canChk.CheckedChanged += (_, _) => { _app.Settings.CanaryGuard = canChk.Checked; _app.SaveSettings(); if (canChk.Checked) _canary.Start(); else _canary.Stop(); UpdateGuardBadge(); };
        var autoQuarChk = new CheckBox { Text = "Tự động cách ly ngay khi Real-time Guard phát hiện Critical", AutoSize = true, Checked = _app.Settings.AutoQuarantineCritical, Margin = new Padding(0, 6, 0, 0) };
        autoQuarChk.CheckedChanged += (_, _) => { _app.Settings.AutoQuarantineCritical = autoQuarChk.Checked; _app.SaveSettings(); };
        var schedScanChk = new CheckBox { Text = "Lên lịch tự động Quick Scan mỗi 24 giờ (khi chạy ngầm)", AutoSize = true, Checked = _app.Settings.ScheduledScanDaily, Margin = new Padding(0, 6, 0, 0) };
        schedScanChk.CheckedChanged += (_, _) => { _app.Settings.ScheduledScanDaily = schedScanChk.Checked; _app.SaveSettings(); };
        var lowCpuChk = new CheckBox { Text = "Chế độ quét nhẹ CPU (BelowNormal — tránh giật máy khi làm việc/chơi game)", AutoSize = true, Checked = _app.Settings.LowCpuMode, Margin = new Padding(0, 6, 0, 0) };
        lowCpuChk.CheckedChanged += (_, _) => { _app.Settings.LowCpuMode = lowCpuChk.Checked; _app.SaveSettings(); };
        var shellChk = new CheckBox { Text = "Thêm 'Quét bằng TinyAV' vào menu chuột phải Windows Explorer", AutoSize = true, Checked = ShellIntegration.IsInstalled(), Margin = new Padding(0, 6, 0, 0) };
        shellChk.CheckedChanged += (_, _) => { if (shellChk.Checked) ShellIntegration.Install(Application.ExecutablePath); else ShellIntegration.Uninstall(); };
        var startupChk = new CheckBox { Text = "Khởi động TinyAV cùng Windows (chạy ngầm ở khay hệ thống)", AutoSize = true, Checked = _app.Settings.StartWithWindows || ShellIntegration.IsStartupEnabled(), Margin = new Padding(0, 6, 0, 0) };
        startupChk.CheckedChanged += (_, _) => { _app.Settings.StartWithWindows = startupChk.Checked; _app.SaveSettings(); ShellIntegration.SetStartup(Application.ExecutablePath, startupChk.Checked); };
        var netBtn = UiKit.Btn("Cập nhật & Chặn C2 Firewall", async (_, _) => await UpdateAndBlockC2(), false, 230);
        var netUnblockBtn = UiKit.Btn("Gỡ chặn C2 Firewall", (_, _) => { TinyAV.Core.Network.NetworkGuard.RemoveFirewallBlock(); MessageBox.Show(this, "Đã gỡ các rule TinyAV-Block-C2.", "Network Guard"); }, false, 175);
        var netRow = UiKit.Row(netBtn, netUnblockBtn);
        var svcInstallBtn = UiKit.Btn("Cài & Bật Service 24/7", (_, _) => ManageService("install-start"), false, 195);
        var svcStopBtn = UiKit.Btn("Dừng & Gỡ Service", (_, _) => ManageService("stop-delete"), false, 165);
        var svcStatBtn = UiKit.Btn("Trạng thái Service", (_, _) => ManageService("status"), false, 155);
        var svcRow = UiKit.Row(svcInstallBtn, svcStopBtn, svcStatBtn);
        var saveKey = UiKit.Btn("Lưu API key", (_, _) =>
        {
            switch ((string)provBox.SelectedItem!) { case "VirusTotal": keys.VirusTotal = keyBox.Text.Trim(); break; case "MetaDefender": keys.MetaDefender = keyBox.Text.Trim(); break; default: keys.OpenTip = keyBox.Text.Trim(); break; }
            keys.Provider = (string)provBox.SelectedItem!; keys.Save(_app.BaseDir);
            _app.Settings.CloudVerify = cloudChk.Checked; _app.SaveSettings();
            MessageBox.Show(this, "Đã lưu (mã hoá DPAPI trong cloud.dat).", "Cloud");
        }, false, 130);
        cloudChk.CheckedChanged += (_, _) => { _app.Settings.CloudVerify = cloudChk.Checked; _app.SaveSettings(); };
        var cloudRow = UiKit.Row(new Label { Text = "Dịch vụ:", AutoSize = true, Margin = new Padding(0, 6, 4, 0) }, provBox, new Label { Text = "API key:", AutoSize = true, Margin = new Padding(12, 6, 4, 0) }, keyBox, saveKey);
        static Label Sec(string t) => new() { Text = t, UseMnemonic = false, Font = new Font("Segoe UI", 10.5f, FontStyle.Bold), ForeColor = UiKit.Accent, AutoSize = true, Margin = new Padding(0, 14, 0, 4) };
        var saveAllBtn = UiKit.Btn("Lưu cài đặt", (_, _) =>
        {
            _app.Settings.UpdateUrl = _urlBox.Text.Trim();
            _app.Settings.UpdateSha256 = _shaBox.Text.Trim();
            _app.Settings.AutoUpdateDb = autoUpdChk.Checked;
            _app.Settings.WatcherEnabled = _watchChk.Checked;
            _app.Settings.AmsiFallback = amsiChk.Checked;
            _app.Settings.BehaviorMonitor = behChk.Checked;
            _app.Settings.CanaryGuard = canChk.Checked;
            _app.Settings.AutoQuarantineCritical = autoQuarChk.Checked;
            _app.Settings.ScheduledScanDaily = schedScanChk.Checked;
            _app.Settings.LowCpuMode = lowCpuChk.Checked;
            _app.Settings.StartWithWindows = startupChk.Checked;
            _app.Settings.CloudVerify = cloudChk.Checked;
            _app.SaveSettings("Lưu cài đặt");
            UpdateGuardBadge();
            MessageBox.Show(this, "Đã lưu toàn bộ cài đặt.", "TinyAV");
        }, true, 140);
        Button? appUpdBtn = null;
        appUpdBtn = UiKit.Btn("Kiểm tra cập nhật App", async (_, _) => await CheckAndUpdateAppAsync(appUpdBtn!), false, 185);
        var cfgExportBtn = UiKit.Btn("Xuất cấu hình…", (_, _) => ExportConfig(), false, 145);
        var cfgImportBtn = UiKit.Btn("Nhập cấu hình…", (_, _) => ImportConfig(), false, 145);
        var updRow = UiKit.Row(upd, appUpdBtn, saveAllBtn, cfgExportBtn, cfgImportBtn);
        var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Padding = new Padding(0, 0, 12, 16) };
        flow.Controls.AddRange(new Control[] { UiKit.Title("Cài đặt && Cơ sở dữ liệu"),
            Sec("1. Cơ sở dữ liệu"), _dbLabel,
            new Label { Text = "URL gói DB (.zip):", AutoSize = true, Margin = new Padding(0, 6, 0, 2) }, _urlBox,
            new Label { Text = "SHA-256 gói DB (tùy chọn, khuyến nghị):", AutoSize = true, Margin = new Padding(0, 6, 0, 2) }, _shaBox,
            new Panel { Height = 6, Width = 10 }, updRow, autoUpdChk,
            Sec("2. Bảo vệ thời gian thực & Hành vi"), _watchChk, note, amsiChk, behChk, canChk, autoQuarChk, schedScanChk, lowCpuChk,
            Sec("3. Mạng C2 & Tích hợp hệ thống"), netRow, svcRow, shellChk, startupChk,
            Sec("4. Tra hash trên đám mây (chỉ gửi SHA-256)"), cloudRow, cloudChk });
        p.Controls.Add(flow);
        return p;
    }

    private void UpdateGuardBadge()
    {
        var on = new List<string>();
        if (_app.Settings.AmsiFallback) on.Add("AMSI");
        if (_app.Settings.WatcherEnabled) on.Add("Watcher");
        if (_app.Settings.BehaviorMonitor) on.Add("ETW");
        if (_app.Settings.CanaryGuard) on.Add("Canary");
        _guardBadge.Text = on.Count > 0 ? "Đang bật:\n" + string.Join(" • ", on) : "Chế độ: Quét theo yêu cầu";
    }

    private void ManageService(string action)
    {
        var svcExe = Path.Combine(_app.BaseDir, "tinyav-svc.exe");
        if (action == "install-start" && !File.Exists(svcExe))
        { MessageBox.Show(this, $"Không thấy {svcExe}.", "TinyAV Service", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
        if (action != "status" && !Program.IsAdmin())
        { MessageBox.Show(this, "Cần chạy TinyAV với quyền Admin (tab Cứu hộ hệ thống → Chạy lại với quyền Admin).", "TinyAV Service", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }

        static (int Code, string Out) Sc(string a)
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("sc.exe", a) { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true });
            p?.WaitForExit(15000);
            var txt = ((p?.StandardOutput.ReadToEnd() ?? "") + "\n" + (p?.StandardError.ReadToEnd() ?? "")).Trim();
            return (p?.ExitCode ?? -1, txt);
        }

        if (action == "status")
        {
            var (c, o) = Sc("query TinyAVService");
            MessageBox.Show(this, c == 0 ? o : "Service chưa được cài đặt.", "Trạng thái TinyAVService");
            return;
        }
        if (action == "install-start")
        {
            Sc($"create TinyAVService binPath= \"{svcExe}\" start= auto DisplayName= \"TinyAV Protection Service\"");
            var (c, o) = Sc("start TinyAVService");
            MessageBox.Show(this, c == 0 ? "Đã cài & khởi động TinyAVService (chạy nền 24/7)." : o, "TinyAV Service");
            return;
        }
        Sc("stop TinyAVService");
        var (dc, doOut) = Sc("delete TinyAVService");
        MessageBox.Show(this, dc == 0 ? "Đã dừng & gỡ TinyAVService." : doOut, "TinyAV Service");
    }

    private async Task UpdateAndBlockC2()
    {
        try
        {
            var ng = new TinyAV.Core.Network.NetworkGuard(_app.DbDir);
            var (ips, doms) = await Task.Run(() => ng.UpdateFeeds());
            var (ok, msg) = await Task.Run(() => ng.ApplyFirewallBlock());
            MessageBox.Show(this, $"Đã tải {ips:N0} IP C2, {doms:N0} domain độc hại.\n{msg}", "Network Guard", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Network Guard lỗi", MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }

    private async Task AutoUpdateDbIfDueAsync()
    {
        if (!_app.Settings.AutoUpdateDb || _running != null || !_app.IsDbStale(TimeSpan.FromHours(24))) return;
        if (!Uri.TryCreate(_app.Settings.UpdateUrl, UriKind.Absolute, out var u) || (u.Scheme != "https" && u.Scheme != "http")) return;
        bool wasWatching = _watcher.Running;
        if (wasWatching) _watcher.Stop();
        try
        {
            await DbUpdater.UpdateAsync(_app.Settings.UpdateUrl, _app.Settings.UpdateSha256, _app.DbDir, _app.Settings.FallbackUpdateUrls);
            TinyAV.Core.AppLog.Info("UI: tự động cập nhật DB thành công.");
            _dbLabel.Text = _app.DbVersionText();
        }
        catch (Exception ex) { TinyAV.Core.AppLog.Warn("UI AutoUpdateDB: " + ex.Message); }
        finally { if (wasWatching && _watchChk.Checked) _watcher.Start(); }
    }

    private void OpenProcessNetViewer()
    {
        using var dlg = new ProcessNetForm(_app);
        dlg.ShowDialog(this);
    }

    private void OpenAutorunManager()
    {
        using var dlg = new AutorunForm(_app);
        dlg.ShowDialog(this);
    }

    private void OpenHealthCheck()
    {
        using var dlg = new HealthCheckForm(_app);
        dlg.ShowDialog(this);
    }

    private void OpenFileInspector()
    {
        using var dlg = new FileInspectorForm(_app);
        dlg.ShowDialog(this);
    }

    private void ExportConfig()
    {
        using var dlg = new SaveFileDialog { Title = "Xuất cấu hình & Whitelist", Filter = "Zip (*.zip)|*.zip", FileName = $"tinyav_config_{DateTime.Now:yyyyMMdd}.zip" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            int n = _app.ExportConfigZip(dlg.FileName);
            MessageBox.Show(this, $"Đã xuất {n} file cấu hình ra:\n{dlg.FileName}", "Xuất cấu hình");
        }
        catch (Exception ex) { TinyAV.Core.AppLog.Error("ExportConfig", ex); MessageBox.Show(this, ex.Message, "Lỗi xuất cấu hình", MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }

    private void ImportConfig()
    {
        using var dlg = new OpenFileDialog { Title = "Nhập cấu hình & Whitelist (.zip)", Filter = "Zip (*.zip)|*.zip" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            int n = _app.ImportConfigZip(dlg.FileName);
            MessageBox.Show(this, $"Đã nhập {n} file cấu hình. Một số tùy chọn sẽ áp dụng đầy đủ khi mở lại tab hoặc khởi động lại TinyAV.", "Nhập cấu hình");
        }
        catch (Exception ex) { TinyAV.Core.AppLog.Error("ImportConfig", ex); MessageBox.Show(this, ex.Message, "Lỗi nhập cấu hình", MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }

    private async Task CheckAndUpdateAppAsync(Button btn)
    {
        if (_running != null) { MessageBox.Show(this, "Đang quét, hãy đợi xong.", "Cập nhật App"); return; }
        var appDir = Path.GetDirectoryName(Application.ExecutablePath)!;
        btn.Enabled = false;
        var prevText = btn.Text;
        btn.Text = "Đang kiểm tra…";
        try
        {
            string? remoteSha = null;
            try { remoteSha = await AppUpdater.FetchRemoteSha256Async(AppUpdater.DefaultAppZipUrl); } catch { }

            bool sameAsLast = !string.IsNullOrWhiteSpace(remoteSha) &&
                              remoteSha!.Equals(_app.Settings.LastAppUpdateSha256, StringComparison.OrdinalIgnoreCase);

            var prompt = sameAsLast
                ? $"Bạn đang dùng bản mới nhất (SHA-256: {remoteSha!.Substring(0, 12)}…).\n\nVẫn muốn tải lại và cài đè từ app-latest?"
                : $"Có bản TinyAV-win-x64.zip trên GitHub (app-latest){(remoteSha != null ? $"\nSHA-256: {remoteSha.Substring(0, 12)}…" : "")}.\n\nTinyAV sẽ tải về, đóng ứng dụng để cập nhật và tự khởi động lại. Tiếp tục?";

            if (MessageBox.Show(this, prompt, "Kiểm tra cập nhật App", MessageBoxButtons.YesNo, sameAsLast ? MessageBoxIcon.Information : MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            AppUpdater.EnsureDirectoryWritable(appDir);
            btn.Text = "Đang tải App…";
            var stageDir = Path.Combine(Path.GetTempPath(), "tinyav_app_stage_" + Guid.NewGuid().ToString("N"));
            var gotSha = await AppUpdater.DownloadAndStageAsync(AppUpdater.DefaultAppZipUrl, remoteSha, stageDir);

            _app.Settings.LastAppUpdateSha256 = gotSha;
            _app.SaveSettings("Lưu cài đặt");

            AppUpdater.LaunchSelfReplaceScript(stageDir, appDir, System.Diagnostics.Process.GetCurrentProcess().Id);
            _allowExit = true;
            Close();
        }
        catch (UnauthorizedAccessException)
        {
            MessageBox.Show(this, $"Không có quyền ghi vào thư mục ứng dụng:\n{appDir}\n\nHãy chạy TinyAV với quyền Admin (tab Cứu hộ hệ thống → Chạy lại với quyền Admin).", "Cập nhật App", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (Exception ex)
        {
            TinyAV.Core.AppLog.Error("App update", ex);
            MessageBox.Show(this, ex.Message, "Cập nhật App thất bại", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            if (!IsDisposed) { btn.Text = prevText; btn.Enabled = true; }
        }
    }

    private async Task UpdateDb()
    {
        if (_running != null) { MessageBox.Show(this, "Đang quét, hãy đợi xong.", "Update DB"); return; }
        _app.Settings.UpdateUrl = _urlBox.Text.Trim(); _app.Settings.UpdateSha256 = _shaBox.Text.Trim(); _app.SaveSettings();
        if (!Uri.TryCreate(_app.Settings.UpdateUrl, UriKind.Absolute, out var u) || (u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "file"))
        { MessageBox.Show(this, "Nhập URL hợp lệ (https://...).", "Update DB"); return; }
        _dbLabel.Text = "Đang tải DB…";
        bool wasWatching = _watcher.Running;
        if (wasWatching) _watcher.Stop();
        try { await DbUpdater.UpdateAsync(_app.Settings.UpdateUrl, _app.Settings.UpdateSha256, _app.DbDir, _app.Settings.FallbackUpdateUrls); MessageBox.Show(this, "Cập nhật DB thành công.", "Update DB"); }
        catch (Exception ex) { TinyAV.Core.AppLog.Error("Update DB", ex); MessageBox.Show(this, ex.Message, "Update DB thất bại", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        finally { if (wasWatching && _watchChk.Checked) _watcher.Start(); }
        _dbLabel.Text = _app.DbVersionText();
    }

    // ===================== Watcher =====================
    private void ToggleWatcher()
    {
        _app.Settings.WatcherEnabled = _watchChk.Checked; _app.SaveSettings();
        if (_watchChk.Checked) _watcher.Start(); else _watcher.Stop();
        UpdateGuardBadge();
    }

    private void ScheduledScanIfDue()
    {
        if (!_app.Settings.ScheduledScanDaily || _running != null) return;
        if ((DateTime.UtcNow - _app.Settings.LastScheduledScanUtc) < TimeSpan.FromHours(24)) return;
        _app.Settings.LastScheduledScanUtc = DateTime.UtcNow;
        _app.SaveSettings();
        TinyAV.Core.AppLog.Info("Scheduled Scan: bắt đầu Quick Scan định kỳ 24h");
        StartScan(null);
    }

    private void OnWatcherDetected(Detection d)
    {
        if (_app.Settings.AutoQuarantineCritical && d.Severity == Severity.Critical && File.Exists(d.Target))
        {
            try
            {
                _app.Quarantine.Quarantine(d.Target, d.Name);
                TinyAV.Core.AppLog.Warn($"Auto-Quarantine: {d.Name} → {d.Target}");
                _tray.ShowBalloonTip(8000, "TinyAV: Đã tự động cách ly", $"{d.Name}\n{d.Target}", ToolTipIcon.Warning);
                return;
            }
            catch (Exception ex) { TinyAV.Core.AppLog.Error("Auto-Quarantine thất bại", ex); }
        }
        _pending.Add(d); _found.Add(d);
        var it = new ListViewItem(new[] { d.Severity.ToString(), d.Name, d.Target, d.Detail ?? "" }) { Tag = d, ForeColor = d.Severity == Severity.Critical ? Color.Firebrick : Color.DarkOrange };
        _results.Items.Add(it); _btnClean.Enabled = _btnIgnore.Enabled = true;
        _tray.ShowBalloonTip(8000, "TinyAV: " + d.Name, d.Target + "\nBấm để xem và cách ly.", ToolTipIcon.Warning);
    }

    private const int WM_DEVICECHANGE = 0x0219, DBT_DEVICEARRIVAL = 0x8000, DBT_DEVTYP_VOLUME = 0x0002;

    protected override void WndProc(ref Message m)
    {
        base.WndProc(ref m);
        if (m.Msg == WM_DEVICECHANGE && _watcher.Running && (int)m.WParam == DBT_DEVICEARRIVAL && m.LParam != IntPtr.Zero
            && System.Runtime.InteropServices.Marshal.ReadInt32(m.LParam, 4) == DBT_DEVTYP_VOLUME)
            BeginInvoke(new Action(OnUsbArrived));
    }

    private void OnUsbArrived()
    {
        if (_running != null) return;
        var drives = ScanOrchestrator.RemovableDrives().ToArray();
        if (drives.Length == 0) return;
        if (MessageBox.Show(this, $"Phát hiện USB mới ({string.Join(", ", drives)}). Quét nhanh & kiểm tra file ẩn?", "TinyAV", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
        { ShowPage(0); StartScan(drives); }
    }
}
