# Những gì đã làm — TinyAV (D32 + AdwCleaner), .NET Framework 4.8

Ngày: 2026-12-15. Mục tiêu: antivirus + cleaner portable theo bộ docs 00–06, target **net48**, x64.

## 1. Kiến trúc
- `TinyAV.sln`: `src/TinyAV.Core` (thư viện), `src/TinyAV.Cli` (`tinyav-cli.exe`), `src/TinyAV.UI` (`TinyAV.exe`, WinForms), `tests/TinyAV.Tests` (xunit, 40 test, tất cả pass).
- Polyfill cho net48 (AES-CBC+HMAC thay AesGcm, hex/SHA256 helper, Index/Range...).
- Đóng gói single-file bằng Costura.Fody: mỗi exe ~5.8 MB, chạy độc lập (kèm e_sqlite3 native). Build: `dotnet build src\TinyAV.UI -c Release -o <dir>` và tương tự cho Cli (build 2 exe vào 2 thư mục riêng rồi copy vào `dist\`). Không dùng script `.ps1`.

## 2. Các lớp phát hiện
1. **Hash**: Bloom filter (TBF1) + SQLite (`threat_hashes.sqlite`). Lookup có lock vì SqliteConnection không thread-safe.
2. **YARA**: engine C# thuần (lexer/parser/evaluator, Aho-Corasick + hex anchor để nhanh). Nạp được 2133/2356 rule signature-base; 0 false positive trên System32. Rule dùng `import`/`for`/xor/base64 bị bỏ qua; file >5 MB không quét YARA.
3. **Heuristic**: WinVerifyTrust (chữ ký nhúng + **catalog**), entropy PE, API đáng ngờ, đuôi kép/RLO, LNK độc hại, autorun.inf, điểm rủi ro ≥ 50.
4. **AdwCleaner-style**: Run keys, Winlogon, Startup, Scheduled Tasks, **WMI subscription**, extension/policy trình duyệt, **tiến trình đang chạy** từ AppData/Temp không ký.

Quick Scan: process + persistence + WMI + browser + Downloads/Desktop/Temp/AppData/ProgramData/Public (giới hạn độ sâu) + USB; cache file sạch (`scancache.txt`). Thực đo trên máy dev: ~63 s lần đầu, 23k file, 5 phát hiện (đều đúng là không-ký/đáng ngờ).

## 3. Cách ly & sửa chữa
- Quarantine AES-256-CBC + HMAC-SHA256, restore (tự thêm whitelist), MoveFileEx khi reboot.
- Backup registry JSON + rollback; `Remediator` sửa Run value / Winlogon / WMI.
- Repair: unlock tools, folder options, winlogon, hosts, proxy, browser policies, USB (hiện file ẩn, cách ly autorun.inf).

## 4. Giao diện (WinForms)
4 tab: Quét / Cách ly & Loại trừ / Cứu hộ hệ thống / Cài đặt & DB. Quick/Custom/USB scan, tray icon, Watcher (FileSystemWatcher), bắt USB cắm vào (WM_DEVICECHANGE), nút **Xem log**.

## 5. Công cụ DB — `tinyav-cli db-build` (thay db_builder.py, đã xóa Python)
`tinyav-cli db-build --out db --yara --validate-dir C:\Windows\System32 --zip --auth-key <key>`
- Nguồn hash: MalwareBazaar API (abuse.ch nay **bắt buộc Auth-Key miễn phí**, link export cũ trả 410), `--input`, `--url`, ClamAV `--clam-hsb/--clam-cvd` (tự giải nén).
- `--yara` tải Neo23x0/signature-base → `rules.yar`; `--validate-dir` loại rule báo nhầm; `--zip` kèm SHA-256.

## 6. Log
`logs\tinyav_YYYYMMDD.log` cạnh exe (UI + CLI): khởi động, module/thư mục, từng phát hiện, tổng kết, lỗi + stack trace.

## 7. Lỗi đã gặp và sửa
- Crash `NullReferenceException` ở `SqliteConnection.Close` (quét song song dùng chung 1 connection) → lock trong `ThreatDb`.
- SQLite không nạp được trong exe gộp Costura → `Microsoft.Data.Sqlite.Core` + `SqliteInit` thủ công.
- Báo nhầm: `*.docx.LNK` ở Recent, shortcut `cmd /c ipconfig /flushdns`, file Windows ký catalog bị báo "không ký", WindowsApps, kết quả trùng.
- `TinyAV.exe` và `tinyav.exe` trùng tên trên Windows → CLI đổi thành `tinyav-cli.exe`.
- Defender chặn EICAR thật → test dùng payload vô hại.

## 8. Giới hạn
- **Không thay thế được Kaspersky/Defender**: không có bảo vệ real-time kernel, phân tích hành vi, chống exploit, firewall, cloud reputation, tự bảo vệ.
- Scheduled Task / extension trình duyệt chỉ báo cáo. Nhiều repair cần chạy Admin. Chỉ x64.
- Hash DB từ API chỉ là mẫu gần đây, không phải toàn bộ MalwareBazaar.

## 9. Hướng phát triển
Chạy service nền + cập nhật DB theo lịch; giám sát hành vi bằng ETW; quét trong archive; (xa) minifilter driver.

---

# Cập nhật lần 2 (2026-12-15)

## 10. Indicator adware/PUP built-in
`BuiltinIndicators` (41 đường dẫn, 28 khóa registry, 13 signer: Conduit, Babylon, Ask, Yontoo, SweetIM, MyWebSearch, Genieo, Wajam, Superfish, Wave Browser, OneStart…) luôn gộp với `adw_indicators.json`; `db-build --indicators file|url` gộp thêm nguồn ngoài. Không có ID extension (chưa có nguồn kiểm chứng được).

## 11. ClamAV
- Phát hiện: `.hsb/.hdb` của ClamAV gần như toàn **MD5 + size** (chỉ ~230 SHA-256). Thêm bảng `hashes_md5`; `HashScanner` tính SHA-256 + MD5 trong 1 lượt đọc.
- `db-build --clam-cvd main.cvd,daily.cvd` → 540.211 MD5+size, DB ~46 MB. Mục `.fp/.sfp` (whitelist của ClamAV) bị loại khỏi DB. `--clam` tự tải nhưng CDN trả 429 nếu tải lặp lại → thông báo rõ ràng.

## 12. Nguồn YARA bổ sung
`--yara-extra` thêm Yara-Rules, Elastic, ReversingLabs (+ `--yara-url zip` tuỳ ý). Mỗi file nạp riêng, bỏ trùng tên, bỏ thư mục "capability" (antidebug/crypto/packers/email/maldocs). `--validate-dir a;b` loại rule báo nhầm **và rule quá chậm** (1 rule `Obfuscated_Strings` làm mỗi file mất 2–47 giây). Kết quả ~9.4k rule.
YaraScanner nay bỏ qua file có chữ ký số hợp lệ (nhanh hơn, ít báo nhầm; đánh đổi: mã độc ký bằng cert bị đánh cắp không bị YARA bắt). Quick Scan trên máy dev: 122 s lần đầu, 7 phát hiện.

## 13. Tra hash trên cloud (tham khảo dự án File-Scan-Tool của bạn)
- `Cloud/`: VirusTotal (`files/{sha}`), MetaDefender (`hash/{sha}`), Kaspersky OpenTIP (`search/hash`) — **chỉ GET theo hash, không upload file**.
- `CloudVerifier` xác minh lần 2 chỉ cho phát hiện mơ hồ (Heuristic/Process, Suspicious–Warning): cloud báo độc (≥3 engine / OpenTIP Red) → nâng Critical `Cloud.Malicious`; cloud sạch rõ ràng (0 engine trên ≥20 / Green) → bỏ báo nhầm; chưa có dữ liệu/lỗi → giữ nguyên + ghi chú. Hash/YARA/Persistence không bị động tới.
- Cache 7 ngày (`cloudcache.json`), giãn cách theo rate limit (VT 16 s), tối đa 25 lượt/lần quét và 400/ngày.
- Khóa API lưu mã hoá DPAPI (`cloud.dat`). CLI: `tinyav-cli cloud key|provider|lookup|status`, `scan --cloud`. UI: tab Cài đặt (chọn dịch vụ, nhập key, bật "Xác minh bằng cloud").
- **Chưa thử với API thật** (cần key của bạn); logic được kiểm bằng provider giả trong test (54 test pass).

## 14. Build DB thực tế và quét thử (2026-12-15)
- `db-build` vào `dist\db`: 100 hash MalwareBazaar (API `get_recent` tối đa 100 mẫu/lần, selector `time` chỉ trả vài mẫu; cần Auth-Key miễn phí của abuse.ch), 9.304 rule YARA (4 nguồn, sau khi loại 82 rule quá chậm/báo nhầm), 41 đường dẫn + 28 khóa registry + 13 signer adware.
- Auth-Key chỉ dùng cho lần build, file chứa key đã bị xoá; không lưu key trong project.
- ClamAV: CDN trả 429 (kể cả đổi mirror) → cần tải tay `main.cvd`/`daily.cvd` rồi `--clam-cvd`; chưa có hash ClamAV trong `dist\db`.
- Quick Scan CLI với DB này: 22.901 file, 68 s, 6 phát hiện (bash.exe của Git, AutoIT script trong Downloads, TriKey.exe, chrome.exe của Playwright, CamViewer + khóa Run); phần lớn là báo nhầm hoặc cần người dùng đánh giá. Không có phát hiện theo hash vì DB hash còn nhỏ.
- So sánh: TinyAV (và ClamAV) không thay thế được Bitdefender/Kaspersky/ESET (thiếu kernel real-time, hành vi/ML, cloud reputation); nên dùng như lớp phụ cùng AV chính.
- Việc còn lại: bổ sung hash ClamAV, thêm loại trừ cho bash.exe/Playwright, thử cloud với API key thật.

---

# Cập nhật lần 3 (2026-12-15)

## 15. AMSI Fallback (`AmsiScanner`)
- Thêm `AmsiScanner` (`amsi.dll`: `AmsiInitialize`, `AmsiOpenSession`, `AmsiScanBuffer`) làm lớp fallback trong `ScanOrchestrator` khi Hash và YARA không phát hiện (quét `.exe`/`.dll`/script ≤ 10 MB, bỏ qua PE đã ký số hợp lệ; tự bỏ qua an toàn nếu `amsi.dll` không khả dụng).
- Thêm `DetectionKind.Amsi`; bật mặc định ở UI (`AppSettings.AmsiFallback`, checkbox trong tab Cài đặt & DB) và CLI (`--no-amsi` để tắt, `--clean` hỗ trợ cách ly).

## 16. Hoàn thiện Remediator & Rollback Registry UI
- `Remediator` xử lý được thêm: `Persistence.Task.UserDir` (backup XML + `schtasks /Delete`), `Browser.ForcedPolicy` (backup Registry + xóa value/subkey), và `PUP.BrowserExtension` (di chuyển thư mục extension vào thư mục backup `ext_...`).
- Tab **Cứu hộ hệ thống** có thêm nút **Rollback Registry…** gọi `RegistryBackup.Rollback` từ file backup `.json`.

## 17. Giảm báo nhầm toolchain & quét trong `.zip` (`ArchiveScanner`)
- Thêm `WhitelistManager.IsKnownDevToolPath` (bỏ qua Heuristic/Process không ký cho `WindowsApps`, `Git\usr\bin`, `Git\bin`, `ms-playwright`, `.nuget\packages`, `Programs\Python`; vẫn quét Hash/YARA).
- Thêm `ArchiveScanner` (`System.IO.Compression`): quét entry thực thi/script bên trong `.zip` (≤ 50 MB/gói, ≤ 50 entry, ≤ 10 MB/entry, đọc giới hạn stream chống zip bomb) qua RLO/đuôi kép, Hash (`ScanBytes`), YARA (`ScanBytes`), và AMSI (`ScanBuffer`); tích hợp vào `ScanOrchestrator` và `Watcher`.

## 18. Tự động build DB & cập nhật gói
- Thêm `--yara-forge` vào `db-build` (tải `yara-forge-rules-core.zip` từ GitHub Releases).
- `DbUpdater` giải nén ra thư mục tạm trước khi thay thế vào `db\`, tự thử tải `<url>.sha256` nếu ô SHA-256 để trống.
- Thêm GitHub Actions `.github/workflows/build-db.yml` chạy hàng ngày (`freshclam` + `db-build --yara-forge --yara --validate-dir C:\Windows\System32 --zip`) và phát hành lên Release `db-latest`.
- Nâng `SQLitePCLRaw.lib.e_sqlite3` / `provider.dynamic_cdecl` lên `2.1.11`. Test: **60/60 pass**; `dist\TinyAV.exe` & `dist\tinyav-cli.exe` đã rebuild bản Release.
