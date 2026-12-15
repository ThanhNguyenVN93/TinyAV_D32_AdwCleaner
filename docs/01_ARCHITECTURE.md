# 01 — Kiến Trúc Hệ Thống (System Architecture)

## 1. Sơ đồ khối tổng thể

```text
+-------------------------------------------------------------------+
|                        UI / CLI Layer                             |
|   [Scan Now]  [Custom Scan]  [System Repair]  [Quarantine]        |
+-------------------------------------------------------------------+
                                 |
                                 v
+-------------------------------------------------------------------+
|                     Scan Orchestrator                             |
|  - Quản lý luồng quét song song (Parallel / Producer-Consumer)    |
|  - Kiểm tra Whitelist / Exclusion trước khi đánh dấu độc hại      |
|  - Tổng hợp kết quả (DetectionReport)                             |
+-------------------------------------------------------------------+
        |                |                 |                |
        v                v                 v                v
+---------------+ +---------------+ +--------------+ +--------------+
| File & Hash   | | YARA &        | | Persistence  | | Browser &    |
| Scanner       | | Heuristic     | | Scanner      | | Network      |
| - Hot folders | | - PE Header   | | - Registry   | | - Extensions |
| - USB Drives  | | - Entropy     | | - Services   | | - Policies   |
| - Running PID | | - WinVerify   | | - Tasks/WMI  | | - Hosts/DNS  |
+---------------+ +---------------+ +--------------+ +--------------+
        \                |                 |                /
         v               v                 v               v
+-------------------------------------------------------------------+
|                    Local Threat DB (Read-Only)                    |
|  - threat_hashes.sqlite (SHA-256 + Bloom Filter)                  |
|  - rules.yar / compiled_rules.yarc                                |
|  - adw_indicators.json (Registry, Paths, Extensions, Signers)     |
+-------------------------------------------------------------------+
                                 |
                                 v
+-------------------------------------------------------------------+
|               Remediation & Quarantine Engine                     |
|  - Kill Process / Suspend Thread                                  |
|  - Mã hóa & di chuyển file vào Quarantine + lưu Metadata JSON     |
|  - Backup & xóa/sửa Registry Key                                  |
|  - System Repair (USB Unhide, Reset Hosts/Winsock/Policies)       |
+-------------------------------------------------------------------+
```

---

## 2. Phân quyền & Môi trường thực thi
- **Quyền Administrator (UAC):**
  - Bắt buộc khai báo `requireAdministrator` trong `app.manifest` (hoặc nâng quyền khi người dùng bấm *Clean / Repair*).
  - Cần quyền Admin để: đọc `HKLM`, sửa `C:\Windows\System32\drivers\etc\hosts`, dừng Windows Services, xóa file trong `ProgramData` / `Program Files`, gỡ khóa Group Policy.
- **Bảo vệ tiến trình & Lock File:**
  - Nếu malware đang chạy và lock file `.exe`:
    1. Terminate Process (hoặc `NtSuspendProcess` trước nếu malware có watchdog hồi sinh lẫn nhau).
    2. Nếu vẫn bị lock bởi hệ thống -> dùng `MoveFileEx(..., MOVEFILE_DELAY_UNTIL_REBOOT)` để xóa khi khởi động lại.

---

## 3. Luồng quét chuẩn (Scan Pipeline)
1. **Pre-Scan:**
   - Load `adw_indicators.json`, khởi tạo `BloomFilter` từ SQLite vào RAM, load compiled YARA rules.
   - Load `whitelist.json` (thư mục dev, file hệ thống đã ký bởi Microsoft, danh sách người dùng loại trừ).
2. **Phase 1 — Memory & Persistence (5–10 giây):**
   - Liệt kê toàn bộ Process đang chạy -> lấy đường dẫn file `.exe` -> quét Hash + Digital Signature + Heuristic.
   - Quét Registry Startup (`Run`, `RunOnce`, `Winlogon`), Scheduled Tasks, Services, WMI Event Subscriptions.
3. **Phase 2 — Browser & Adware Indicators (3–5 giây):**
   - Quét profile Chrome, Edge, Cốc Cốc, Firefox (Extensions, Policies, Search Engines).
4. **Phase 3 — Hot Locations & USB (10–20 giây):**
   - Quét `Downloads`, `Desktop`, `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `C:\ProgramData`, và các ổ đĩa rời (`DriveType.Removable`).
5. **Post-Scan:**
   - Hiển thị danh sách phát hiện theo mức độ: **Critical (Malware)**, **Warning (PUP/Adware)**, **Suspicious (Heuristic)**.
   - Không tự động xóa khi chưa có xác nhận của người dùng (tránh cảm giác phiền như Kaspersky).
