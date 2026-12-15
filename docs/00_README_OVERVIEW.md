# TinyAV (D32 + AdwCleaner Style) — Tổng Quan Dự Án

## 1. Mục tiêu dự án
Xây dựng một công cụ Antivirus & System Cleaner **siêu nhẹ, portable (không cần cài đặt), không quảng cáo/popup**, kết hợp tinh hoa của:
- **D32 Antivirus:** Gọn nhẹ, chuyên trị virus USB/shortcut/autorun, quét tiến trình ẩn, phục hồi file bị ẩn và sửa lỗi hệ thống Windows.
- **AdwCleaner:** Quét cực nhanh (10–30 giây) các điểm nóng (Registry, Services, Scheduled Tasks, Browser Extensions/Policies, thư mục User), giao diện trực quan 1 nút bấm (*Scan -> Clean -> Reboot/Done*).

Mục tiêu chính là làm công cụ **Second-opinion Scanner + Cứu hộ máy + Dọn Adware/PUP** thay thế cho các bộ AV thương mại nặng nề (như Kaspersky), đồng thời **tôn trọng tuyệt đối thư mục code/tool cá nhân** thông qua Whitelist chủ động.

---

## 2. Triết lý thiết kế
1. **Portable First:** Build ra 1 file `.exe` duy nhất (hoặc 1 folder gọn nhẹ), chạy được ngay cả trên USB cứu hộ hoặc Windows Safe Mode.
2. **Zero Background Bloat:** Mặc định không chạy ngầm tốn RAM. (Tùy chọn bật *User-mode Watcher* chỉ khi cần).
3. **Fast Targeted Scan:** Không quét mù quáng toàn bộ ổ cứng 500GB; tập trung quét đúng các điểm nóng và bề mặt tấn công thực tế.
4. **Safe & Reversible:** Mọi file bị xóa hoặc key Registry bị sửa đều phải được **Backup / Quarantine** để có thể khôi phục (Restore) nếu phát hiện nhầm.

---

## 3. Tech Stack đề xuất (Windows)
- **Ngôn ngữ chính:** **C# (.NET 8/9)** với **WinForms** hoặc **WPF** (hoặc **Native AOT** nếu làm CLI/UI nhẹ), vì:
  - Gọi Win32 API (`P/Invoke`), Registry, WMI, Task Scheduler, Digital Signature (`WinVerifyTrust`) cực kỳ thuận tiện.
  - Dễ đóng gói `PublishSingleFile` thành 1 file `.exe`.
- **Database cục bộ:** **SQLite** (`Microsoft.Data.Sqlite`) + **Bloom Filter** trên RAM để tra cứu SHA-256 tốc độ cao.
- **Pattern Engine:** **libyara** (qua `libyara.NET` hoặc gọi wrapper C/C++ DLL) để chạy YARA rules.
- **DB Builder / Updater (Script phụ trợ):** **Python 3** (hoặc C# console tool) để kéo feed từ Internet, lọc, biên dịch và đóng gói thành file `.db` nén (`zstd`/`gzip`).

---

## 4. Danh mục tài liệu trong thư mục này
| File | Nội dung |
| :--- | :--- |
| [00_README_OVERVIEW.md](./00_README_OVERVIEW.md) | Tổng quan, mục tiêu, triết lý & tech stack |
| [01_ARCHITECTURE.md](./01_ARCHITECTURE.md) | Kiến trúc hệ thống, luồng xử lý & phân quyền |
| [02_DATABASE_SOURCES_AND_PIPELINE.md](./02_DATABASE_SOURCES_AND_PIPELINE.md) | Nguồn lấy DB miễn phí & pipeline build DB từ A-Z |
| [03_DETECTION_ENGINES.md](./03_DETECTION_ENGINES.md) | Chi tiết Hash, YARA, Heuristic, PE & AdwCleaner rules |
| [04_SYSTEM_REPAIR_AND_QUARANTINE.md](./04_SYSTEM_REPAIR_AND_QUARANTINE.md) | Cách ly an toàn (Quarantine) & bộ công cụ cứu hộ Windows |
| [05_UI_UX_AND_USER_MODE_WATCHER.md](./05_UI_UX_AND_USER_MODE_WATCHER.md) | Thiết kế giao diện, Whitelist & giám sát User-mode |
| [06_IMPLEMENTATION_ROADMAP.md](./06_IMPLEMENTATION_ROADMAP.md) | Lộ trình code từng giai đoạn & quy trình test an toàn |
