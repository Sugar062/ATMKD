# Phase 0 — Phân tích repository

Ngày kiểm tra: 07/12/2026. Repository: https://github.com/Stipenlufi/Secure-Wave-Analyzer.
Baseline: `90c408a056358ee0616a8b997b2cd913f4813db8` (Fix device classifier tests).
Clone mới tại `C:\Users\SUGARLAP\Secure-Wave-Analyzer`; Git status ban đầu sạch, không có dữ liệu SQLite của người dùng. Không commit hoặc push.

## Giấy phép và môi trường

`LICENSE`: MIT, Copyright (c) 2026 Secure Wave Analyzer Contributors. Giữ nguyên giấy phép/thông báo. Dữ liệu OUI có Apache-2.0 và attribution riêng trong `data/`, phải tiếp tục giữ cả hai. PDF môn học/bài báo không được mặc nhiên coi là MIT; bản gốc và bản trích xuất ở ngoài Git hoặc `.local/` được ignore.

README yêu cầu Python 3.12+. Baseline chính dùng Python 3.12.13 trên Windows 11 build 26200, môi trường `.venv-phase0`. Python mặc định của máy là 3.11.15 nên không dùng nó làm baseline chính. Tkinter/sqlite3 là thư viện chuẩn; dependencies: Scapy >=2.5, Matplotlib >=3.8, ReportLab >=4, pytest >=8. Không có lock file. Phiên bản thực tế ở `phases/phase_0_test_results.json`.

## Cấu trúc và entry point

`app.py` → logging → tạo thư mục → `get_database()` → kiểm tra optional packages → `MainWindow.mainloop()`. Không có `main.py`, không có package `app/`. Tạo ngay `app/` sẽ xung đột tên với `app.py`; kiến trúc mới cần tránh điều đó.

| Thành phần thực tế | Trách nhiệm hiện tại | Quyết định kế thừa |
|---|---|---|
| `app.py`, `config/settings.py`, `.env.example` | Khởi động, cấu hình immutable, palette tối, nạp env tối giản | KEEP entry point/palette; IMPROVE kiểm tra cấu hình và capability |
| `gui/main_window.py`, pages/widgets/dialogs | Sáu trang English: Dashboard, WiFi Networks, Security Analyzer, Scan History, Reports, Settings; ttk Treeview/Notebook | KEEP Tkinter/ttk và điều hướng; IMPROVE nội dung, worker/error states |
| `gui/dashboard.py` | Scan worker nhưng tự điều phối scan, thiết bị, đánh giá, SQL repository, lịch sử | REFACTOR orchestration sang application service |
| `core/wifi_scanner.py` | Netsh Windows; nmcli/iwlist Linux; airport macOS; dedup BSSID | KEEP Windows command và dataclass outcome; REFACTOR parser; không mở rộng hỗ trợ OS khác |
| `core/network_discovery.py`, `core/connected_devices.py` | Scapy ARP, ping sweep, ARP cache; hai đường discovery trùng trách nhiệm | REFACTOR về một adapter, scope/interface/consent rõ ràng |
| `core/vendor_lookup.py`, `device_classifier.py` | OUI offline, heuristic hostname/vendor | KEEP lookup có attribution; IMPROVE nhãn best effort, không biến heuristic thành phát hiện tấn công |
| `core/risk_engine.py` | Cộng điểm 0–100, LOW<=30, MEDIUM<=70, HIGH>70; device heuristics | REMOVE khỏi đường đánh giá AI Edition sau checkpoint; giữ legacy lịch sử/test để chuyển đổi có kiểm soát |
| `core/security_analyzer.py`, `recommendation_engine.py` | So chuỗi auth/cipher, WPS mặc định false; vulnerabilities và khuyến nghị | REFACTOR sang rules có evidence/reference; bỏ kết luận vượt bằng chứng |
| `database/models.py` | NetworkRecord, DeviceRecord, ScanSession gắn schema DB | IMPROVE; ADD domain evidence độc lập GUI/SQL |
| `database/database.py`, `repositories.py`, `schema.sql` | SQLite thread-local, queries parameterized, FK/index, upsert và snapshots scan | KEEP repository pattern/schema cũ; IMPROVE transactions/errors; ADD migrations, assessment snapshots |
| `core/scan_history.py`, `history_analyzer.py` | So BSSID, auth/cipher/signal/risk/devices; trend score | KEEP comparison; IMPROVE tách performance/security và versioned assessments |
| `core/report_generator.py`, `utils/export_utils.py` | Network/devices PDF+CSV; history CSV | KEEP ReportLab/CSV; IMPROVE evidence, limitations, escaping và report failures |
| `tests/` | 53 tests sáu file | KEEP toàn bộ baseline; ADD parser/evidence/AI/migration tests sau từng phase |
| Native Wi-Fi/RSN, import/manual, AI, credentials | Không có | ADD trong Phase 3–8, không tuyên bố sẵn có |

## Những vấn đề cụ thể

1. **Netsh chỉ nhận nhãn English.** Missing field được giữ `Unknown`, nhưng không phân biệt lỗi command/không có mạng/locale không hỗ trợ. `run_command()` bỏ returncode/stderr và dùng encoding mặc định. Signal được đổi % thành dBm ước lượng nhưng model không ghi trạng thái ước lượng. Frequency có trong model nhưng Windows parser chưa điền; không có band/radio/RSN/PMF/WPS evidence.
2. **SSID fallback gán sai BSSID.** Dashboard và dialog thử BSSID rồi fallback SSID đầu tiên. Hai AP cùng SSID không đủ căn cứ gắn thiết bị. `get_local_ip()` chọn route tới 8.8.8.8, subnet bị đoán /24; ARP cache chưa scope chặt interface. Có thể dùng nhầm Ethernet/VPN.
3. **Thiếu xác nhận quyền quét thiết bị.** `Dashboard._run_scan()` tự gọi association; dialog có thể tự bắt đầu discovery. Docstring nói authorized không thay được xác nhận từ người dùng. Chưa thực hiện active device scan trong audit.
4. **Heuristic vượt phạm vi.** Randomized MAC/unknown vendor/hostname Android có thể bị coi suspicious; đây không phải bằng chứng tấn công. Unknown authentication cộng 15 và unknown cipher cộng 5, WPS missing được coi false. Điểm/threshold không có reference/version. `NetworkRecord` mặc định LOW/0 dù chưa đánh giá; empty dashboard/scan có thể hiện security score 100.
5. **Đánh giá chuỗi chưa nhất quán.** `calculate_network_risk()` nhận `WPA-Personal` nhưng `_detect_vulnerabilities()` chỉ so `auth_u == 'WPA'`. `None detected` dễ gây hiểu nhầm khi chỉ quan sát vài trường. WPA3 chưa kiểm tra SAE/cipher/PMF; OWE chưa hỗ trợ.
6. **Threading mới giải quyết một phần.** Scan nằm ở daemon thread, callback dùng `after()` từ worker; chưa có queue/main-thread poll, cancellation và finally bao toàn workflow. Ngoại lệ persistence có thể để nút Scanning bị kẹt. Báo cáo chạy đồng bộ; socket reverse lookup không có timeout tổng.
7. **SQLite chưa có migration/transaction nghiệp vụ.** `CREATE TABLE IF NOT EXISTS` không nâng cấp DB cũ. `execute()` commit từng câu nên save_session/device replace có thể lưu dở. Fetch lỗi trả []/None, khởi tạo schema bắt lỗi nhưng không fail rõ. Chưa lưu evidence, assessment version, AI/settings/secret.
8. **Report chưa đủ phạm vi đồ án.** Bảng PDF ngắn, chưa có assessment ID/evidence/references/coverage/limitations. Paragraph chứa SSID/BSSID ở device report chưa escape markup. CSV chưa xử lý spreadsheet formula injection. History chỉ có CSV, không có history PDF dù README diễn đạt rộng hơn. CSV helper đếm iterator sau ghi có thể ghi log sai số dòng.
9. **Dependencies.** Không thấy `tshark` hoặc `nmap` trong PATH. Scapy cảnh báo `No libpcap provider available`; điều này chưa chứng minh trạng thái cài Npcap trên mọi đường dẫn. Không tự cài công cụ hệ thống hoặc chạy Administrator.

## Database thực tế

Bảy bảng: `scan_sessions`, `scan_networks`, `scan_network_devices`, `networks`, `devices`, `network_devices`, `device_scan_history`. `networks.bssid` unique; liên kết session và devices có FK/cascade/index. Thiết bị chưa biết dùng NULL count, là điểm đáng giữ. Scan snapshot có auth/cipher/score nhưng không có raw evidence, provenance, policy version hoặc assessment session độc lập.

## Kiểm chứng baseline

`python tools/baseline_audit.py` trong venv 3.12: **53 passed in 1.99s**, 0 failed, 0 skipped. Hidden-root smoke tạo và mở lần lượt sáu page, database `.local/audit/smoke.db`, chặn subprocess khi khởi tạo GUI; thành công. Đây là kiểm tra constructor/event loop ngắn, chưa là kiểm thử thao tác trực quan hoặc quét Wi-Fi thật. Test dùng fixtures/mocks/SQLite tạm, không chứng minh dữ liệu vô tuyến thực tế.

README, LICENSE, dependencies, entry point, scanner, device discovery, assessment, schema/repos, history/report và test đã được kiểm tra. README cũ không được dùng làm bằng chứng một tính năng chạy đúng nếu chưa kiểm chứng code/test.
