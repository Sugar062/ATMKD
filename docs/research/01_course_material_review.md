# Nghiên cứu tài liệu môn học

Reference IDs `LOCAL-01`…`LOCAL-09`; nhóm D. Phân biệt **trang PDF** với số slide/trang in. Slides hiển thị 20-Feb-2021 nhưng chứa nội dung Cisco 2006/2008 và tài liệu cũ hơn; ngày xuất PDF không phải ngày cập nhật tri thức. Không dùng metadata `DOAN`/`Karen Alderson` để tự gán tác giả bộ môn.

## Phạm vi đọc liên quan

| Nguồn | Phần đã xem phục vụ đề tài | Nội dung áp dụng |
|---|---|---|
| LOCAL-01, 38 trang | PDF 1–5, 17, 27–28, 36: wireless/mobile, shared medium, fading | Giới hạn quan sát theo vị trí/thời điểm; RSSI không là bằng chứng lỗi bảo mật |
| LOCAL-02, 56 trang | PDF 6–15, 29–44: architecture, BSS/ESS, frames, beacon/probe, auth/association; xem hình PDF 13/29/33 | Mỗi BSSID là một AP/BSS; không merge chỉ bằng SSID; chỉ cần metadata management frames |
| LOCAL-03, 48 trang | WLAN technologies/components/topologies; trọng tâm PDF 12–23, 26–40, 44–48 | AP là bridge, router có nhiều vai trò; scan khác connection; router settings cần nguồn quản trị |
| LOCAL-04, 23 trang | PDF 1–7, 17–22: CIA, IDS/IPS, hardening/patch/service | Đánh giá cấu hình khác IDS; cập nhật firmware và dịch vụ chỉ là tiêu chí khi có evidence |
| LOCAL-05, 35 trang | Confidentiality/authentication/integrity PDF 1–5; symmetric/AES 10–13; hash/CA 21–25; nonce/authentication 29–35 | Tách authentication/cipher/integrity; chứng chỉ Enterprise không suy ra từ nhãn 802.1X |
| LOCAL-06, 43 trang | Discovery 7–8; packet sniffers/basic vulnerabilities PDF 23–31; unsecured WLAN/management risks 35–43 | Default credentials, remote administration, credential hygiene; không triển khai attack/IDS |
| LOCAL-07, 33 trang | PDF 1–2, 7–10, 12–33: security components, MFP, access control, WEP | Không bảo đảm an toàn tuyệt đối; MAC filtering/vendor/SSID không đủ xác thực |
| LOCAL-08, 59 trang | PDF 1–6, 11–28, 31–50, 58–59: WLAN security, WEP, RSN, 802.1X/EAP/CCMP/TKIP | Căn cứ lý thuyết chính cho mô hình security evidence và findings |
| LOCAL-09, 203 trang | Contents; §3.6.6–3.7 (PDF 66–83), checklist §3.10 PDF 87–91, đặc biệt 3.7.7.5–8 | Mẫu checklist quản trị; mục tiêu confidentiality/integrity/authenticity/availability và giới hạn WEP |

Không khẳng định đã đọc trọn sách 203 trang. Cellular/Bluetooth/infrared/NFC, tính toán RSA và hướng dẫn khai thác không dùng cho chức năng. Text đã trích toàn bộ để tra cứu; bảng trên là phạm vi nghiên cứu thực tế, không dùng số trang trích xuất như thước đo chất lượng nghiên cứu.

## Cơ sở lý thuyết để bảo vệ đồ án

Một ESS có thể gồm nhiều BSS dùng cùng SSID. BSSID nhận diện BSS trong dữ liệu quan sát, không là bằng chứng danh tính chủ sở hữu. Beacon/probe response quảng bá khả năng; thông tin đó chưa chứng minh client thực sự thương lượng cơ chế nào hoặc cấu hình phía RADIUS có đúng không. Không cần kết nối vào mạng để liệt kê AP, nhưng không thể từ đó suy ra toàn bộ client LAN.

Authentication xác định/quản lý bên tham gia; encryption bảo vệ bí mật dữ liệu; integrity giúp phát hiện sửa đổi. Nhãn `AES` chưa chỉ rõ mode/key length; giữ nguyên độ chính xác của nguồn thay vì tự nâng thành `CCMP-128`. `Open System Authentication` của management handshake lịch sử không đồng nghĩa chắc chắn dữ liệu không mã hóa: LOCAL-08 PDF 14 trình bày trường hợp Open authentication đi cùng WEP. Rule Open phải cần thêm bằng chứng cipher/protocol.

WEP có vấn đề IV ngắn/tái sử dụng, RC4/key management, CRC không phải MAC mật mã và thiếu bảo vệ management. TKIP là giải pháp chuyển tiếp, không phải khuyến nghị hiện đại. CCMP kết hợp AES counter mode với CBC-MAC; PSK và 802.1X là hai đường tạo PMK. Chỉ dùng phần lý thuyết này để giải thích, không thu khóa/handshake để cracking.

## Nội dung cũ và mâu thuẫn cần xử lý

- LOCAL-03 PDF 44 khuyên WPA2/WPA Mixed Personal; LOCAL-08 PDF 50 khuyên chỉ WPA2 thay TKIP. Không kế thừa mixed WPA/TKIP; đối chiếu `WFA-WPA3-V4` §2.5/3.4 và `NIST-97` để chọn cipher hiện đại.
- Sách LOCAL-09 §3.7.7.6 và checklist chấp nhận WEP tốt hơn không bảo vệ; đó là nhận định lịch sử, **không đưa thành PASS** hoặc khuyến nghị WEP cho dự án hiện nay.
- LOCAL-07 PDF 23 khuyến khích ẩn SSID trong khi LOCAL-08 PDF 11/21 giải thích giới hạn. Dự án không cộng điểm cho hidden SSID, không coi broadcast SSID là lỗi bảo mật.
- Không chuyển “thay khóa mỗi tháng”, “8 ký tự + 3 nhóm ký tự”, con số % sự cố hoặc thời gian cracking trong slides thành ngưỡng/ước lượng xác suất hiện tại. Password policy chỉ nhận mô tả chính sách, không nhận mật khẩu thật; chưa có threshold dài/ngắn được chuẩn hóa cho mọi context Wi-Fi.
- Beacon time unit được giản lược thành 1ms trong LOCAL-02 PDF 42; Microsoft `MS-BSS-ENTRY` định nghĩa đúng **1 TU = 1,024 microseconds**. Chuẩn hóa phải theo API, không dùng con số giản lược.
- Cisco MFP trong slides cần phân biệt với chuẩn PMF/802.11w. Không dùng tên MFP vendor làm bằng chứng MFPC/MFPR.
- Tài liệu cũ thiếu WPA3/OWE/RSNXE/RSN overriding; bổ sung WFA v4.0, RFC-8110, Microsoft hiện hành.

## Quyết định

Kế thừa nền tảng của môn học, dùng nguồn A/C cập nhật để xác định điều kiện rule. Đánh giá cấu hình trong phạm vi snapshot; không suy ra sự kiện tấn công, cổng mở là CVE, unknown client là kẻ tấn công hoặc WPA3 là an toàn tuyệt đối. Chi tiết traceability ở tài liệu 06; rule/severity vẫn là đề xuất chờ checkpoint Phase 2.
