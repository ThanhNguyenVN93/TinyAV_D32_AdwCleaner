# TinyAV D32 + AdwCleaner (.NET Framework 4.8, portable)

Antivirus/cleaner portable: 2 file exe độc lập (Costura single-file), không cần cài đặt, x64.

| File | Vai trò |
|---|---|
| `TinyAV.exe` | Giao diện WinForms (4 tab: Quét / Cách ly & Loại trừ / Cứu hộ hệ thống / Cài đặt & DB) |
| `tinyav-cli.exe` | Dòng lệnh (quét, cách ly, sửa chữa, công cụ YARA) |
| `db\` | `threat_hashes.sqlite`, `bloom.bin`, `rules.yar`, `adw_indicators.json` (tạo bằng `tinyav-cli db-build`) |

## Build
```
dotnet test TinyAV.sln
dotnet build src\TinyAV.UI  -c Release -o dist     (-> dist\TinyAV.exe)
dotnet build src\TinyAV.Cli -c Release -o dist     (-> dist\tinyav-cli.exe)
```
Tạo DB (không cần Python/script):
```
tinyav-cli db-build --out db --yara --validate-dir C:\Windows\System32 --zip --auth-key <abuse.ch key>
```
Nguồn hash: MalwareBazaar API (abuse.ch nay **bắt buộc Auth-Key miễn phí**, https://auth.abuse.ch; có thể đặt biến `ABUSECH_AUTH_KEY`), `--input file.txt`, `--url <txt>`, `--clam-hsb`, `--clam-cvd` (tự giải nén, không cần sigtool). `--yara` tải Neo23x0/signature-base; `--validate-dir` loại rule báo nhầm trên file sạch.

Dùng exe: mở `TinyAV.exe` → tab "Cài đặt & DB" → Update DB (không cần script nào).

## Lớp phát hiện
1. **Hash** — Bloom filter (TBF1) + SQLite (MalwareBazaar, ClamAV hsb/cvd tuỳ chọn).
2. **YARA** — engine C# thuần (không cần libyara). Hỗ trợ: chuỗi text/hex/regex (nocase, wide, ascii, fullword), điều kiện and/or/not, so sánh, `filesize`, `uintXX/intXX(be)`, `at`, `in`, `N of`, `any/all/none of`, `#count`. Rule dùng `import`/module (`pe`...), `for`, `xor`, `base64` bị bỏ qua (~10% signature-base). File >5 MB không quét YARA.
3. **Heuristic** — WinVerifyTrust (chữ ký nhúng + catalog), entropy PE, API đáng ngờ, đuôi kép/RLO, LNK độc hại, autorun.inf, điểm rủi ro ≥ 50.
4. **AdwCleaner-style** — Run keys, Winlogon, Startup, Scheduled Tasks, WMI subscription, extension/policy trình duyệt, tiến trình chạy từ AppData/Temp không ký.

Quick Scan: tiến trình đang chạy + persistence + WMI + trình duyệt + Downloads/Desktop/Temp/AppData/ProgramData/Public (giới hạn độ sâu) + USB; có cache "file sạch" (`scancache.txt`, tự vô hiệu khi DB/rules đổi; `--no-cache` để bỏ qua).

## CLI
```
tinyav-cli scan quick | <path> [--clean] [--no-cache]
tinyav-cli quarantine list|restore <id>|delete <id>
tinyav-cli exclude <pattern>
tinyav-cli repair usb <drive>|unlock|folder|winlogon|hosts|proxy|policies
tinyav-cli yara-check <rules> | yara-profile <rules> <file> | yara-validate <rules> <cleanDir> <out>
tinyav-cli test-eicar <dir>          (Defender có thể chặn EICAR thật)
--db <thư mục db>
```
Mặc định **không xoá gì**; `--clean` cách ly (AES-256-CBC + HMAC, restore được; Restore tự thêm vào whitelist). Thay đổi registry được backup JSON và có rollback.

## Giới hạn đã biết
- Scheduled Task / extension trình duyệt chỉ báo cáo, không tự sửa. Cần quyền Admin cho nhiều thao tác repair (UI chạy `asInvoker`).
- "Update DB" cần URL do người dùng cấu hình (không có server mặc định).
- Heuristic "không ký + thư mục rủi ro" sẽ báo các app tự build/portable không ký → dùng Loại trừ.
- Không chạy mã độc thật trên máy dev; test dùng payload vô hại `TINYAV-HARMLESS-TEST-PAYLOAD`.
