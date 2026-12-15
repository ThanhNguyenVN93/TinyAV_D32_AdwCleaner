# 05 — Giao Diện (UI/UX), Whitelist & User-Mode Watcher

## 1. Thiết kế UI/UX (Tối giản, Không làm phiền)
Học theo đúng sự gọn gàng của **AdwCleaner**:
- **Không quảng cáo, không upsell, không popup thông báo vớ vẩn.**
- Chia làm **4 tab chính** ở sidebar bên trái:
  1. **Dashboard / Scan:**
     - Nút lớn: **Quick Scan** (Quét nhanh ~15s: Memory, Persistence, Browsers, Hot Folders) và **Custom / USB Scan** (Chọn ổ đĩa/thư mục bất kỳ).
     - Thanh tiến trình hiển thị đang quét module nào + tổng số file/key đã kiểm tra.
  2. **Quarantine & Exclusions:**
     - Danh sách file đã cách ly (nút *Restore* / *Delete Permanently*).
     - Quản lý **Whitelist / Exclusions** (thêm thư mục code, file cá nhân).
  3. **System Repair (Cứu hộ D32):**
     - Các checkbox chọn nhanh: *Hiện file ẩn USB*, *Mở khóa Regedit/TaskMgr*, *Reset Hosts*, *Reset Proxy/Winsock*, *Xóa Browser Policies*.
  4. **Settings & DB Update:**
     - Hiển thị ngày cập nhật DB hiện tại, nút **Update DB**.
     - Công tắc bật/tắt **User-mode Watcher** (mặc định TẮT để tiết kiệm RAM nếu người dùng chỉ muốn quét thủ công).

---

## 2. Cơ chế Whitelist & Exclusion (Tránh lỗi của Kaspersky)
Để không bao giờ xóa nhầm đồ nghề của chính mình:
1. **Path Exclusions:** Hỗ trợ wildcard & thư mục gốc (ví dụ: `D:\code\**`, `C:\Users\kiemt\.vscode\**`). Kiểm tra trước khi hash file để tiết kiệm thời gian quét.
2. **Trusted Signers (Chữ ký số tin cậy):**
   - File có chữ ký số hợp lệ (`WinVerifyTrust` trả về `0`) từ các nhà phát hành lớn (Microsoft Corporation, Google LLC, JetBrains, Valve...) -> **Bỏ qua Heuristic** (chỉ check nhanh nếu cần thiết).
3. **File Hash Whitelist:** Lưu SHA-256 các file an toàn mà người dùng đã bấm *Ignore / Restore*.

---

## 3. Tùy chọn User-Mode Watcher (Thay thế nhẹ cho Real-time Protection)
Nếu muốn có lớp bảo vệ chạy ngầm nhẹ nhàng (< 15–20 MB RAM) mà **không cần viết Kernel Driver**:

1. **Giám sát thư mục nóng (`FileSystemWatcher` / `ReadDirectoryChangesW`):**
   - Theo dõi `Created` và `Renamed` tại:
     - `Downloads`
     - `Desktop`
     - `%TEMP%`
     - `%APPDATA%`
   - Khi có file `.exe`, `.msi`, `.ps1`, `.vbs`, `.bat`, `.lnk` mới xuất hiện -> chờ 200ms cho file ghi xong -> chạy **Hash + YARA + Heuristic**.
   - Nếu phát hiện độc hại -> hiện 1 toast notification gọn nhẹ (hoặc âm thanh cảnh báo) cho phép bấm **Quarantine** ngay.
2. **Giám sát USB mới cắm (`WM_DEVICECHANGE`):**
   - Tự động hiện thông báo hỏi: *"Phát hiện USB mới (E:\). Quét nhanh & kiểm tra file ẩn?"*.
3. **Giám sát Process mới (WMI / ETW):**
   - Lắng nghe sự kiện tạo process mới; nếu file `.exe` chạy từ `%TEMP%` hoặc `%APPDATA%` mà không có chữ ký số + khớp YARA -> tự động Suspend/Kill và hỏi người dùng.
