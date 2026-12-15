# Linux compatibility audit — 2026-12-15

Phạm vi: rà soát source Python tracked bằng tìm kiếm WinDLL/windll/WINFUNCTYPE/winreg/netsh/PowerShell/đường dẫn Windows/subprocess/platform; đọc các entrypoint/caller liên quan đến app, scanner, import/capture, AI credentials, reports, workers và setup. Không xóa code Windows hoặc archive. Kiểm tra import/GUI bằng Python Windows với backend Linux giả lập; không coi đây là chạy native Linux.

| Khu vực | Phát hiện | Xử lý / giới hạn |
|---|---|---|
| secure_wave.collectors.scanner | Trước đây chỉ gọi Windows Native rồi Netsh | Dispatch Linux sang collector.linux; yêu cầu interface rõ ràng; Windows fallback giữ nguyên |
| gui.pages.scanner | Nhãn/adapter IDs và nút Netsh theo Windows | Linux có Refresh Adapters/Details và Target Selection cho live; backend Windows vẫn dùng UI cũ |
| native_wifi.py | ctypes wlanapi.dll/WINFUNCTYPE | DLL chỉ load bên trong _library sau os.name guard; module import không gọi DLL. Linux scanner không gọi Native |
| ai/credentials.py | advapi32.dll/Windows Credential Manager | Existing os.name guards đã đủ; Linux dùng session memory, không persistent key giả; không thay provider |
| infrastructure/processes.py | Windows executable paths và OEM decode | Thêm return None trên non-Windows trước Windows path fallback; creationflags/OEM/Npcap đã có guard |
| collector/reader.py | Program Files Wireshark fallback | Đã có os.name guard; Linux dùng PATH/TSHARK_PATH. Thêm encapsulation verification cho cả live và import |
| local_devices.py | PowerShell/Get-NetIPConfiguration | Báo unsupported rõ trên non-Windows trước gọi Windows API/subprocess; local device inventory Linux ngoài phạm vi passive Collector |
| core/wifi_scanner.py, core/network_discovery.py, utils/network_utils.py | Legacy netsh/native platform paths | Các entrypoint có platform dispatch; không thay thế code cũ đang hoạt động. GUI Scanner chính dùng service/src backend mới |
| gui/main_window.py, gui/workers.py | Worker daemon + destroy có thể kết thúc trước cleanup | Normal close cancel và đợi job cleanup; Tk chỉ update từ queue/main thread; root helper EOF/deadline độc lập khi GUI crash |
| reports/security_report.py | Windows Arial font lookup | Không crash trên Linux: existing Helvetica fallback. PDF Unicode ngoài ASCII cần kiểm tra font trên Ubuntu; evidence JSON Unicode không mất dữ liệu |
| tools/ui_capture.py | PrintWindow/user32/gdi32 | Chỉ công cụ developer, có os.name guard; không thuộc startup/runtime Collector |
| tools/check_native_wifi.py, tools/live_assessment_check.py và docs/archive | Probe Windows và tài liệu lịch sử | Không thuộc Ubuntu launch path; giữ phục vụ lịch sử, không chạy như Linux acceptance |
| requirements.txt | Python packages | Không có pywin32/Windows-only requirement; Tk/sqlite là gói hệ thống/stdlib. Python >=3.11 vì tomllib |
| config/settings.py, paths.py, database, history | Pathlib/SQLite project-relative | Dùng lại; không hardcode drive cho Ubuntu output/database |
| scripts/*.sh | Working directory và line endings | cd theo script location, quote path, eol=lf, normal user GUI; không WSL/Docker/kernel/driver/model setup |

Không phát hiện import winreg trong runtime. Không chứng nhận toàn bộ utility developer chạy cross-platform; các tool Windows không nằm trong application startup. Không bổ sung active local-device inventory Linux, persistent Linux AI secret store hoặc thay toàn bộ report engine vì ngoài phạm vi Collector.

Các rủi ro còn phải nghiệm thu: đường dẫn gói iw/ip/nmcli Ubuntu, NetworkManager và Polkit desktop agent, quyền dumpcap, RTL8188EUS monitor + radiotap/filter, sysfs/driver identity khi đổi mode, unplug/replug, Unicode font PDF. Xem Hardware Test và Test Report.
