# 04 — Cách Ly (Quarantine) & Bộ Công Cụ Cứu Hộ Hệ Thống

Một tool thay thế AV thực thụ không được xóa thẳng file (dễ gây mất dữ liệu nếu nhận diện nhầm), và phải có bộ sửa lỗi hệ thống mạnh mẽ kiểu **D32 + AdwCleaner**.

---

## 1. Cơ chế Quarantine (Cách ly an toàn)
Khi người dùng chọn **Clean / Quarantine** một file độc hại:

1. **Ngắt tiến trình giữ file:**
   - Tìm tất cả process có đường dẫn trùng với file cần cách ly -> `Process.Kill()`.
   - Nếu là DLL đang bị inject vào `explorer.exe`, cân nhắc unload hoặc hẹn xóa khi reboot (`MoveFileEx`).
2. **Mã hóa & Di chuyển:**
   - Tạo thư mục ẩn/bảo vệ (ví dụ `C:\ProgramData\TinyAV\Quarantine\` hoặc `./Quarantine/` nếu chạy portable).
   - Đổi tên file thành `<UUID>.quar` và **mã hóa nhẹ (XOR với key cố định hoặc AES-256)** để các AV khác (như Windows Defender) không quét nhầm vào kho cách ly, đồng thời ngăn file tự chạy lại.
   - Tạo file `<UUID>.meta.json` đi kèm:
     ```json
     {
       "id": "550e8400-e29b-41d4-a716-446655440000",
       "original_path": "C:\\Users\\kiemt\\Downloads\\crack_tool.exe",
       "sha256": "...",
       "detection_name": "Heuristic.HighEntropy.Unsigned",
       "quarantined_at": "2026-12-15T12:45:00+07:00",
       "original_attributes": "Normal"
     }
     ```
3. **Tính năng Restore (Khôi phục):**
   - Giải mã `<UUID>.quar` trả về đúng `original_path`.
   - Tự động thêm `sha256` hoặc `original_path` đó vào `whitelist.json` để lần quét sau không bắt lại nữa.

---

## 2. Backup & Rollback Registry
Trước khi xóa hoặc sửa bất kỳ Registry Key nào:
- Xuất nhánh Registry đó ra file `.reg` (hoặc lưu cấu trúc JSON: `Hive`, `KeyPath`, `ValueName`, `ValueType`, `ValueData`) vào thư mục `Quarantine/RegBackup/`.
- Cho phép người dùng khôi phục lại chỉ với 1 cú click nếu sửa nhầm.

---

## 3. Bộ Công Cụ Cứu Hộ (System Repair — Chất D32 & AdwCleaner)
Cung cấp một tab **System Repair** riêng với các nút sửa chữa độc lập:

| Tính năng | Kỹ thuật thực hiện trên Windows |
| :--- | :--- |
| **Hiện file ẩn trên USB / Ổ đĩa** | Duyệt đệ quy thư mục trên ổ đĩa được chọn, gỡ thuộc tính `FileAttributes.Hidden` và `FileAttributes.System` (trừ các thư mục hệ thống chuẩn như `System Volume Information`, `$RECYCLE.BIN`), đồng thời xóa `autorun.inf` độc hại. |
| **Mở khóa Task Manager, Regedit, CMD** | Xóa/đặt `0` cho các giá trị `DisableTaskMgr`, `DisableRegistryTools`, `DisableCMD` trong `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System` và `HKLM\...`. |
| **Khôi phục Folder Options & Hiện đuôi file** | Reset `NoFolderOptions` về `0`; bật `HideFileExt = 0` trong `Explorer\Advanced` để tránh bị lừa bởi double extension (`.pdf.exe`). |
| **Sửa Winlogon (Shell / Userinit)** | Kiểm tra và đặt lại `Shell = "explorer.exe"`, `Userinit = "C:\Windows\system32\userinit.exe,"`. |
| **Reset File Hosts** | Backup file `C:\Windows\System32\drivers\etc\hosts` cũ, ghi lại nội dung mặc định sạch của Windows (gỡ bỏ các dòng chặn Windows Update / AV sites). |
| **Reset Proxy & Winsock (AdwCleaner)** | Xóa `ProxyEnable = 0`, `ProxyServer` lạ trong `Internet Settings`; chạy `netsh winsock reset` và `ipconfig /flushdns`. |
| **Gỡ Browser Policies ép buộc** | Xóa các key policy không mong muốn trong `HKLM/HKCU\SOFTWARE\Policies\Google\Chrome` và `Microsoft\Edge` (chỉ áp dụng khi phát hiện máy cá nhân không thuộc Domain/MDM công ty). |
