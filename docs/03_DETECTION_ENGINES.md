# 03 — Chi Tiết Các Engine Phát Hiện (Detection Engines)

Để đạt độ chính xác cao mà vẫn gọn nhẹ, TinyAV kết hợp **4 lớp phát hiện** chạy nối tiếp từ nhanh đến sâu.

---

## 1. Engine 1: Hash Lookup (Tốc độ tối đa)
- **Áp dụng cho:** Mọi file thực thi (`.exe`, `.dll`, `.sys`, `.scr`, `.msi`), script (`.ps1`, `.vbs`, `.js`, `.bat`, `.cmd`), và file đang chạy trong RAM.
- **Giới hạn kích thước:** Bỏ qua các file quá lớn (ví dụ > 100 MB như file ISO, video, game data) để tránh nghẽn I/O, hoặc chỉ quét header/YARA nếu cần.
- **Quy trình:**
  1. Đọc file theo buffer (64 KB) -> tính **SHA-256**.
  2. Tra **Bloom Filter** trên RAM.
  3. Nếu khớp -> tra **SQLite** để lấy `family` và `severity`.

---

## 2. Engine 2: YARA Pattern Scanner (Bắt biến thể)
- **Áp dụng cho:** File trong điểm nóng (`Downloads`, `Desktop`, `%TEMP%`, `%APPDATA%`, USB) và file của tiến trình không có chữ ký số.
- **Ưu điểm:** Bắt được mã độc đã bị đổi vài byte, đổi icon, hoặc các đoạn script PowerShell/VBS obfuscated.
- **Lưu ý hiệu năng:** Đặt timeout cho mỗi file (ví dụ 2–3 giây) khi chạy YARA để tránh treo UI nếu gặp file nén phức tạp.

---

## 3. Engine 3: Heuristic & PE Analyzer (Không cần DB — Chất D32)
Đây là phần giúp tool bắt được **virus mới 0-day hoặc virus USB nội địa** mà chưa có trong bất kỳ DB nào:

1. **Kiểm tra Chữ ký số (`WinVerifyTrust` API):**
   - File nằm trong `C:\Windows` hoặc `Program Files` nhưng không có chữ ký số hợp lệ -> **Nghi vấn cao**.
   - File đang chạy nền từ `%APPDATA%` / `%TEMP%` / `C:\Users\Public` mà không có chữ ký số -> **Cảnh báo**.
2. **Double Extension & Giả mạo tên:**
   - Phát hiện file có tên dạng `*.pdf.exe`, `*.docx.exe`, `*.jpg.scr`, hoặc chứa ký tự **RLO (`U+202E` Right-to-Left Override)** dùng để đảo ngược đuôi file đánh lừa người dùng.
3. **Shortcut (`.lnk`) & Script độc hại (Đặc sản USB):**
   - Parse cấu trúc file `.lnk` (Windows Shell Link): Nếu `TargetPath` trỏ tới `cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe` kèm tham số ẩn (`/c`, `-enc`, `-w hidden`, `curl`, `Invoke-Expression`) -> **Đánh dấu độc hại**.
   - Kiểm tra file `autorun.inf` ở gốc các ổ đĩa.
4. **PE Header & Shannon Entropy:**
   - Tính **Entropy** của các section trong file PE (`.text`, `.data`, `.rsrc`):
     - File bình thường có entropy ~ 5.0 – 6.5.
     - File bị pack/mã hóa (UPX, Themida, Crypter của malware) thường có entropy **> 7.2** (gần mức ngẫu nhiên tuyệt đối 8.0).
   - **Import Address Table (IAT) Scoring:** Cộng điểm nghi vấn nếu file không có chữ ký số lại import đồng thời các API hay dùng để Process Injection: `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `NtUnmapViewOfSection`, `SetWindowsHookEx`.
   - *Quy tắc:* Không chỉ dựa vào 1 dấu hiệu để kết luận malware (tránh báo nhầm phần mềm pack hợp lệ). Kết hợp **hệ thống tính điểm (Risk Score >= ngưỡng)** mới cảnh báo.

---

## 4. Engine 4: AdwCleaner-style System Scanner
Quét trực tiếp cấu hình Windows theo `adw_indicators.json` và các vị trí chuẩn:

1. **Persistence (Khởi động cùng Windows):**
   - `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` & `RunOnce`
   - `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` & `RunOnce` (cả node `WOW6432Node`)
   - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` (kiểm tra `Shell` phải là `explorer.exe`, `Userinit` phải là `C:\Windows\system32\userinit.exe,`)
   - Thư mục `shell:startup` và `shell:common startup`.
   - **Scheduled Tasks** (`C:\Windows\System32\Tasks` hoặc COM `TaskScheduler`): Soi các task chạy script/exe từ thư mục User/Temp.
   - **WMI Persistence:** Kiểm tra `__EventFilter`, `CommandLineEventConsumer`, `__FilterToConsumerBinding` trong namespace `root\subscription`.
2. **Browser Audit (Chrome / Edge / Cốc Cốc / Firefox):**
   - Đọc `AppData\Local\Google\Chrome\User Data\Default\Extensions` (và các profile khác) -> đối chiếu Extension ID với blacklist, hoặc cảnh báo extension cài từ ngoài Store (sideloaded).
   - Kiểm tra Registry Policies của Chrome/Edge (thường bị adware tạo để khóa nút gỡ extension).
   - Kiểm tra shortcut trình duyệt trên Desktop/Taskbar xem có bị chèn thêm URL quảng cáo vào cuối `Arguments` hay không.
