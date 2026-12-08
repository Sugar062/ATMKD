# Thu thập dữ liệu — mã nguồn thực tế

Ứng dụng ưu tiên Windows 10/11, Python 3.12+ và card Wi-Fi tích hợp. Đã kiểm thử trên Windows 11 của workspace; chưa xác nhận mọi driver.

Nút Scan Networks gọi `application/service.py` → `collectors/scanner.py` → `native_wifi.py`. Native mở handle, enum interfaces, đăng ký callback ACM, gọi WlanScan, chờ notification theo interface, đọc và copy BSS/IE, rồi Free/unregister/Close. Thành công của WlanScan chỉ xác nhận nhận request. Timeout có nhãn cache. Observation time lấy host timestamp của BSS; collection time nằm riêng trong metadata.

ABI được kiểm tra: WLAN_BSS_ENTRY 360 bytes, IE offset tại352. Parser kiểm tra list/count/offset/TLV/suite bounds. `information_elements.py` đọc RSN/WPA/WPS; privacy bit không đủ khẳng định WEP. RSN/802.1X ghi RSN-Enterprise vì chưa đủ xác định WPA3 Enterprise. Unsupported/malformed giữ UNKNOWN. Netsh fallback khi All interfaces; locale chưa hỗ trợ giữ Unknown, AES summary không tự thành full CCMP.

`collectors/local_devices.py` đọc kết nối Native và IPv4 thực của interface bằng script PowerShell cố định, không suy /24. Chỉ private subnet tối đa256 địa chỉ, exact connected BSSID và người dùng xác nhận. Scapy ARP hoặc Nmap host discovery; basic services chỉ20ports khi chọn rõ. Vendor lookup kế thừa offline; hostname có thể Unknown. Không xem unrecognized/vendor/port như bằng chứng tấn công.

TShark chỉ offline beacon/probe response và RSN fields được phiên bản cài đặt hỗ trợ. Không gửi capture/payload lên AI. Capture Ethernet hoặc thiếu security metadata báo giới hạn. TShark chưa trích đầy đủ mọi legacy/vendor IE; thiếu công cụ vẫn dùng scan/CSV/JSON/manual.

Kiểm thử: `python -m pytest -q tests/test_collectors_v02.py tests/test_tshark_v02.py`. Hardware: `python tools/check_native_wifi.py`, raw vào `.local/phase3` đã bỏ qua Git. Adapter off/location denied/driver khác cần kiểm thử thủ công; không tự nâng quyền hoặc cài công cụ.
