# 02 — Nguồn Database & Quy Trình Build DB (A–Z)

Để tool nhẹ kiểu D32 + AdwCleaner nhưng vẫn bắt được mã độc mới, DB được chia làm **3 phần độc lập**, xây dựng tự động bằng một script cập nhật (DB Builder).

---

## 1. Nguồn dữ liệu miễn phí & hợp pháp

### A. Malware Hash Feeds (Cho Hash Engine)
1. **Abuse.ch — MalwareBazaar** (Ưu tiên số 1)
   - *Recent CSV (48h/30 ngày gần nhất):* `https://bazaar.abuse.ch/export/csv/recent/`
   - *Full SHA256 Dump:* `https://bazaar.abuse.ch/export/txt/sha256/full/` (hoặc bản recent `https://bazaar.abuse.ch/export/txt/sha256/recent/`).
   - *Ưu điểm:* Sạch, ít false positive, có kèm tên malware family (ví dụ: `RedLine`, `Lumma`, `AgentTesla`, `Remcos`).
2. **ClamAV Daily Database (`daily.cvd`)**
   - Tải qua mirror ClamAV hoặc dùng `sigtool --unpack daily.cvd`.
   - Sau khi giải nén sẽ có các file:
     - `.hsb` (SHA-256 / SHA-1 hashes)
     - `.hdb` (MD5 hashes)
     - `.ndb` / `.ldb` (Hex signatures — có thể chuyển đổi hoặc lọc phần hash dùng trực tiếp).
3. **Abuse.ch — ThreatFox / URLhaus**
   - Dùng nếu muốn check thêm domain/IP độc hại trong file `hosts` hoặc cấu hình proxy/DNS.

### B. YARA Rules (Cho Pattern Engine)
Thay vì chỉ dựa vào hash (đổi 1 byte là lọt), dùng bộ YARA rules cộng đồng:
1. **Neo23x0 / signature-base** (GitHub) — Chất lượng rất cao, ít báo nhầm, chia rõ thư mục `yara/`.
2. **Yara-Rules / rules** (GitHub) — Tổng hợp nhiều rule theo nhóm (`malware/`, `ransomware/`, `webshells/`, `packers/`).
3. **Elastic / protections-artifacts** (GitHub) — Rule chuẩn công nghiệp, tập trung vào hành vi và kỹ thuật tấn công thực tế trên Windows.

> **Lưu ý quan trọng:** Không nên nhồi toàn bộ hàng nghìn file `.yar` vào vì sẽ có rule bị lỗi cú pháp hoặc báo nhầm (false positive). Hãy lọc bỏ các rule quá chung chung (như `packer` chỉ báo UPX) hoặc test qua tập file sạch của Windows trước khi đóng gói.

### C. AdwCleaner-style Indicators (Tự tổng hợp & duy trì)
Lưu trong file `adw_indicators.json`, gồm:
- **Malicious Chrome/Edge Extension IDs:** Lấy từ các báo cáo bảo mật cộng đồng (ví dụ repo theo dõi extension độc hại trên GitHub) hoặc tự bổ sung.
- **PUP / Adware Publisher Blacklist:** Tên các công ty chuyên bundle adware trong Digital Signature.
- **Registry & Path Patterns:** Các key policy trình duyệt bị ép (`ExtensionInstallForcelist`, `HomepageLocation`), các thư mục adware phổ biến.

---

## 2. Cấu trúc lưu trữ DB cục bộ

### A. `threat_hashes.sqlite`
```sql
CREATE TABLE IF NOT EXISTS hashes (
    sha256 TEXT PRIMARY KEY,
    family TEXT,
    source TEXT,
    severity INTEGER DEFAULT 2 -- 1: PUP, 2: Malware, 3: Critical/Ransomware
);
```
*Mẹo tối ưu tốc độ:*
- Lúc build DB, xuất thêm 1 file `bloom.bin` (Bloom Filter với tỷ lệ false-positive ~0.1%, chứa 500.000 hash chỉ tốn khoảng ~900 KB RAM).
- Khi quét file: Tính SHA-256 -> Check `BloomFilter.Contains(hash)` trên RAM (mất < 1 microsecond). Chỉ khi Bloom Filter trả về `true` mới query xuống SQLite để xác nhận chính xác và lấy tên `family`.

### B. `compiled_rules.yarc`
- Dùng `yarac` (YARA compiler) biên dịch toàn bộ file `.yar` đã lọc thành 1 file binary duy nhất (`compiled_rules.yarc`).
- Load file đã biên dịch nhanh hơn gấp nhiều lần so với parse text `.yar` mỗi lần mở app.

### C. `adw_indicators.json`
```json
{
  "version": "2026.12.15",
  "paths": [
    "%LOCALAPPDATA%\\ExampleAdware",
    "%APPDATA%\\BadUpdater"
  ],
  "registry_keys": [
    "HKLM\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist",
    "HKCU\\SOFTWARE\\Policies\\Microsoft\\Edge\\HomepageLocation"
  ],
  "browser_extensions": [
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  ],
  "blocked_signers": [
    "Example Unwanted Software Ltd"
  ]
}
```

---

## 3. Pipeline cập nhật DB tự động (DB Builder)
Tạo 1 script (`build_db.py` hoặc tool CLI riêng) chạy định kỳ (hoặc chạy trên GitHub Actions rồi đẩy release về cho app tải 1 file `.zip`/`.zst` duy nhất):

1. **Fetch:** Tải `sha256` từ MalwareBazaar + kéo repo YARA rules mới nhất.
2. **Filter & Deduplicate:** Loại bỏ dòng comment, trùng lặp, chuẩn hóa chữ thường (lowercase) cho SHA-256.
3. **Validate YARA:** Chạy `yarac` thử trên từng file `.yar`; file nào lỗi compile hoặc match nhầm vào thư mục sạch `C:\Windows\System32` thì tự động loại.
4. **Build Artifacts:**
   - Tạo `threat_hashes.sqlite` + `bloom.bin`.
   - Compile `compiled_rules.yarc`.
   - Đóng gói chung với `adw_indicators.json` thành `tinyav_db_vYYYYMMDD.zst`.
5. **App Update:** Khi người dùng bấm **Update DB** trong tool, app tải đúng 1 file `.zst` này về, verify SHA-256 của gói DB, rồi giải nén ghi đè vào thư mục `db/`.
