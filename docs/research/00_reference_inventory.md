# Kiểm kê tài liệu — Phase 0

Ngày kiểm tra 07/12/2026. Chi tiết SHA-256, dung lượng, số trang, metadata và các trang ít text: [reference_inventory.json](reference_inventory.json).

Nguồn gốc trên máy: `Desktop/lt_atmkd/lt_atmkd.zip`, chín PDF bên cạnh; hai PDF còn lại ở `Downloads/`. ZIP kiểm tra CRC thành công, chín PDF hiện có khớp SHA-256 với member tương ứng. Không giải nén lặp hoặc ghi đè. Các file đọc được bằng pypdf, không bị chặn bởi mã hóa. Text có nhãn **PDF PAGE** được tạo tại `.local/references/`, không commit bản trích xuất.

| ID | Tài liệu | Trang PDF | Trạng thái ở cuối kiểm kê |
|---|---|---:|---|
| LOCAL-01 | Chapter-1-Introductions | 38 | Accessible; cần nghiên cứu nền tảng liên quan |
| LOCAL-02 | Chapter-2-802-11-Standard | 56 | Accessible; BSS/ESS/beacon/authentication/frame |
| LOCAL-03 | Chapter-3-WLAN | 48 | Accessible; AP, WLAN và cấu hình |
| LOCAL-04 | Chapter-4-ModernNetworkThreats | 23 | Accessible; chỉ dùng giải thích rủi ro |
| LOCAL-05 | Chapter-5-Crypto | 35 | Accessible; authentication/encryption/integrity |
| LOCAL-06 | Chapter-6-Attacks | 43 | Accessible; không triển khai tấn công/IDS |
| LOCAL-07 | Chapter-7-Components-WS | 33 | Accessible; kiểm soát truy cập, WEP |
| LOCAL-08 | Chapter-8-WLAN-Security | 59 | Accessible; security, WPA2, EAP/TKIP |
| LOCAL-09 | Wolfgang Osterhage — Wireless Network Security, Second Edition | 203 | Accessible; chưa coi filename là bằng chứng quyền tái phân phối |
| LOCAL-10 | A Comprehensive survey of WiFi Analyzer Tools | 9 | Trang 1 ResearchGate cover, bài báo trang PDF 2–9; DOI khớp metadata/nội dung |
| LOCAL-11 | Wi-Fi Security Analyzer/Auditor | 44 | Trang 34–44 ít/không text; cần xem hình trước khi kết luận thiếu nội dung |

Tổng 591 trang PDF. Chín tài liệu môn học thuộc nhóm D; LOCAL-10 nhóm B (conference paper, chưa dùng như tiêu chuẩn); LOCAL-11 nhóm E. Metadata author của slides không đủ xác nhận người biên soạn; không tự gán tác giả/DOI. Slides thể hiện ngày 20-Feb-2021. LOCAL-11 bìa ghi 2024–2025 nhưng metadata file tạo 01/12/2025; giữ cả hai thông tin, không sửa niên khóa.

**Accessible không có nghĩa đã đọc toàn bộ.** Kết quả đọc, trang/section và giới hạn được cập nhật trong các review Phase 1. Không upload tài liệu hoặc mạng lên AI.

Nguồn ngoài: browser tool trả HTTP 400 khi mở GitHub và search; truy cập HTTP trực tiếp vẫn hoạt động. Manifest URL ở [external_sources.json](external_sources.json), receipts/raw snapshots tại `.local/external/`. NIST landing có thể 403 nhưng bản Legacy PDF truy cập được. Ghi riêng mọi URL lỗi; không mô tả nguồn không đọc được như đã đọc.
