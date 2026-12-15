# 06 — Lộ Trình Triển Khai (Roadmap) & Hướng Dẫn Test An Toàn

## 1. Cấu trúc thư mục Code đề xuất
```text
TinyAV/
├── src/
│   ├── TinyAV.Core/                 # Logic quét, Hash, BloomFilter, PE/Heuristic, Quarantine
│   │   ├── Scanners/
│   │   │   ├── HashScanner.cs
│   │   │   ├── YaraScanner.cs
│   │   │   ├── HeuristicScanner.cs  # Entropy, WinVerifyTrust, LNK parser, Double-ext
│   │   │   ├── PersistenceScanner.cs# Registry Run, Tasks, Services, WMI
│   │   │   └── BrowserScanner.cs    # Chrome/Edge/Firefox extensions & policies
│   │   ├── Repair/
│   │   │   ├── UsbRepair.cs         # Unhide files, remove autorun.inf
│   │   │   └── SystemRepair.cs      # Hosts, Winsock, Proxy, Unlock TaskMgr/Regedit
│   │   ├── Quarantine/
│   │   │   └── QuarantineManager.cs # Encrypt, Metadata JSON, Restore
│   │   └── Models/
│   ├── TinyAV.UI/                   # WinForms hoặc WPF (Portable single-file .exe)
│   └── TinyAV.Watcher/              # (Optional) Tray app chạy User-mode Watcher
├── tools/
│   └── db_builder.py                # Script tải MalwareBazaar + YARA -> build .sqlite & bloom.bin
├── db/                              # Chứa DB đã build (threat_hashes.sqlite, bloom.bin, rules.yarc)
└── tests/
```

---

## 2. Lộ trình thực hiện theo từng giai đoạn

### Phase 1: MVP — Bộ quét dòng lệnh & DB Builder (1–2 tuần)
- Viết `tools/db_builder.py` tải danh sách SHA-256 recent từ **MalwareBazaar** -> nạp vào `threat_hashes.sqlite` và sinh `bloom.bin`.
- Code `HashScanner` + `WhitelistManager` trên C# (chỉ định loại trừ `D:\code`).
- Test quét thư mục `Downloads` và `Desktop` bằng CLI.

### Phase 2: Sức mạnh D32 & AdwCleaner (2–3 tuần)
- Code `HeuristicScanner`:
  - Kiểm tra chữ ký số bằng `WinVerifyTrust`.
  - Tính Shannon Entropy cho file PE.
  - Parse file `.lnk` phát hiện lệnh PowerShell/CMD ẩn.
- Code `PersistenceScanner` & `BrowserScanner` (Registry `Run`, `Policies`, Scheduled Tasks, Chrome/Edge Extensions).
- Code `UsbRepair` & `SystemRepair` (hiện file ẩn, sửa `hosts`, mở khóa `Regedit`/`Taskmgr`).

### Phase 3: YARA Engine & UI Portable (2 tuần)
- Tích hợp `libyara` và biên dịch bộ YARA rules từ `Neo23x0/signature-base` (đã lọc false-positive).
- Dựng giao diện WinForms/WPF sạch sẽ 4 tab + `QuarantineManager` (mã hóa + Restore).
- Đóng gói `dotnet publish -p:PublishSingleFile=true` thành 1 file `.exe` portable.

### Phase 4: User-Mode Watcher (Tùy chọn)
- Thêm Tray Icon nhẹ theo dõi `Downloads`, `%TEMP%`, và sự kiện cắm USB mới.

---

## 3. Quy tắc Test An Toàn (Bắt buộc tuân thủ)
**KHÔNG BAO GIỜ** tải hoặc chạy malware thật trực tiếp trên máy chính đang dùng để code!

1. **Dùng EICAR Test File:**
   - Chuỗi chuẩn quốc tế để test AV (hoàn toàn vô hại):
     `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
   - Lưu chuỗi này thành `eicar.com` hoặc `eicar_test.txt` và thêm SHA-256 của nó vào DB test để kiểm tra luồng Scan -> Quarantine -> Restore.
2. **Tạo mẫu giả lập (Mock Threats):**
   - Tự tạo file `.lnk` trỏ tới `cmd.exe /c echo test` để test LNK parser.
   - Tạo thư mục ẩn + file `autorun.inf` giả trên 1 ổ USB ảo (VHD/VHDX hoặc thư mục test) để test chức năng USB Repair.
   - Tạo file `.txt` đổi tên thành `test.pdf.exe` (hoặc chèn ký tự RLO) để test Double Extension detector.
3. **Dùng Windows Sandbox / VM:**
   - Nếu muốn test trên các mẫu malware thật lấy từ MalwareBazaar, luôn chạy trong **Windows Sandbox** hoặc **VMware/VirtualBox** đã tắt Shared Folders và tắt mạng (Host-only).
