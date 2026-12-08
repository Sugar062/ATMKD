# Phase 3 — Data Collection

## Objective và Results

Thu thập mạng xung quanh thực tế trên Windows, ưu tiên card tích hợp và giữ Netsh dự phòng.

## Research

Đã đọc Microsoft WLAN_BSS_ENTRY, WlanGetNetworkBssList, WlanScan, WlanRegisterNotification về layout, memory ownership, callback và quyền vị trí. HTTPS trực tiếp thay web connector bị HTTP400; receipts trong .local/implementation_sources.

## Changed Files và Architecture

domain/models.py; infrastructure/processes.py; collectors/native_wifi.py, information_elements.py, netsh_scanner.py, scanner.py, local_devices.py; tests/test_collectors_v02.py; tools/check_native_wifi.py.

Không xóa module/test gốc; các file mới thuộc các tầng có nhiệm vụ được nêu trong Source Code Map.

## Execution Flow

Native Open/Enum/Register/Scan → notification theo interface → copy BSS/IE có bounds → Free/unregister/Close. Netsh chỉ fallback hoặc action riêng. Collector trả AccessPoint/ScanResult, không Tkinter/SQL/risk.

## Testing Results

27 parser/scope tests passed tại mốc Phase3. Test ban đầu coi RSN capabilities tùy chọn là bắt buộc được sửa oracle; vẫn kiểm tra truncation bắt buộc/optional bị cắt. ABI360/IEoffset352 được kiểm tra trước đọc. Live: Native22BSSID/1interface, completed_notification/no warning; Netsh22. Raw identifiers giữ .local/phase3.

## Manual Testing Guide

Bật Wi-Fi/location, chạy python tools/check_native_wifi.py, đối chiếu count/freshness với Netsh. Thử tắt adapter/location trên máy thử riêng. Không cần Administrator/monitor mode.

## Known Issues và Blockers

Chưa thử mọi driver hoặc location-denied/adapter-off; không làm gián đoạn kết nối hiện tại. Scapy/Nmap live chưa chạy; không LAN probe hoặc cài công cụ. Timeout có nhãn cache, cancel hợp tác.

## Next Phase

Phase4: import/normalization. Các cải tiến tiếp theo giữ timestamp quan sát BSS thật và đọc connected scope không suy SSID hoặc /24.
