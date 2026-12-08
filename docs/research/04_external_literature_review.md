# Nghiên cứu bên ngoài

Ngày truy cập 07/12/2026. Danh mục, versions, URLs và trạng thái ở [references](references.md); HTTP/hash receipts ở `external_access_receipts.json`. Raw snapshots được giữ local, không commit. Browser tool HTTP400; dùng HTTP trực tiếp tới publisher/official docs và Crossref. Không coi HTTP200 là bằng chứng đã đọc toàn tài liệu.

## Kết quả đối chiếu quan trọng

| Nguồn và phần đã đọc | Kết quả áp dụng | Giới hạn |
|---|---|---|
| NIST-153 (2012), Executive Summary, §1.2, §2.1–2.2, §3.4 | Cấu hình chuẩn cần đánh giá/duy trì, tách guest/internal, xét scope và định kỳ | Không có WPA3/OWE; §3 còn bao IDS, không triển khai phần đó; không phải chứng nhận compliance |
| NIST-97 (2007), Executive Summary, WEP/RSN, §4.3/7 | Cơ sở lịch sử cho WEP/TKIP/CCMP, phân biệt authentication/keying và confidentiality | Bản cũ, không dùng một mình cho hiện trạng WPA3; chưa xác minh trạng thái hiệu lực trên landing |
| WFA-SEC (trang security hiện hành) | WPA3 dùng PMF; Enhanced Open mã hóa không xác thực | Trang tổng quan không mô tả mọi operating mode |
| WFA-WPA3-V4 (4.0, 21/10/2026), §1.4, §2.1–2.5, §3.1–3.5, §4–5, §15 | Personal Only MFPC/MFPR=1/1; Transition MFPC/MFPR=1/0 và SAE association cần PMF; WPA1/WEP/TKIP không cùng WPA3; OWE/RSN overriding cần xử lý đúng mode | Không phải mọi yêu cầu chứng nhận có thể quan sát; không tuyên bố WPA3-compliant từ beacon |
| RFC-8110 (2017), §1/3/4.2/7 | OWE có pairwise encryption nhưng không chứng thực danh tính; không bảo vệ end-to-end | RFC Informational, không phải Internet Standards Track; không coi OWE bằng WPA3-Personal |
| IEEE-80211 landing | Xác nhận 802.11-2024 và scope MAC/PHY, published 28/04/2025 | **Chưa đọc full standard**; không gán clause giả; layout IE dựa thêm MS/WS/WFA |
| MS-SCAN, MS-BSS, MS-BSS-ENTRY | Register notification trước scan, chờ complete/fail/timeout; enum interface; IE offset từ đầu entry, size/bounds; frequency kHz, RSSI dBm | Driver/cache/AP data không được tin mù quáng; ctypes ABI phải test trên Windows |
| MS-LOCATION, update 30/05/2025 | Scan/BSS/available list/current connection có thể ACCESS_DENIED khi không có precise location consent | Không tự nâng quyền hoặc đổi Windows Settings |
| TSHARK/WS-WLAN | Offline `-r`, field extraction; có field AKM/cipher/MFPC/MFPR; nhận diện hỗ trợ theo phiên bản | Field registry khác nhau theo version; Ethernet capture không chứa beacon/RSN |
| NPCAP/SCAPY/NMAP docs | Raw 802.11 tùy adapter/driver/monitor; ARP chỉ local; discovery Nmap khác port scan | Không cài/tự bật monitor mode; không quét LAN khi chưa scope/consent |
| CERT-WPS, VU#723755 | Vấn đề cụ thể của PIN external registrar, khuyên tắt tính năng tương ứng | Advisory 2011/2012, không chứng minh tất cả WPS/PBC implementations hiện tại dễ khai thác |
| NIST-30r1 (2012), §2.3.1–2.3.3 | Risk cần likelihood + impact + assumptions; dữ liệu thiếu cần nêu uncertainty; qualitative bins phải giải thích | Không có số mức Wi-Fi bắt buộc; không cung cấp trọng số 0–100 cho đồ án |
| NIST-AI (2024), §2.2/2.4 | Confabulation, citations sai, privacy/automation bias | Không chứng minh LLM tăng accuracy của auditor; cần rubric thực nghiệm |
| OWASP-LLM (LLM01 Prompt Injection) | Dữ liệu SSID/notes/import không là instruction; least privilege và output validation | Prompt đơn thuần không bảo đảm chống injection; response schema không chứng minh text đúng |

## Nghiên cứu khoa học bổ sung

**DRAGON-PAPER:** Mathy Vanhoef và Eyal Ronen, “Dragonblood: Analyzing the Dragonfly Handshake of WPA3 and EAP-pwd”, IEEE S&P 2020 theo trang tác giả `DRAGONBLOOD`. Full PDF truy cập được; nghiên cứu abstract/introduction và các kết luận liên quan implementation/transition. Không dùng các kết quả 2019/2020 để tự gán CVE cho một AP năm 2026. Ý nghĩa thiết kế: protocol label không đủ; firmware/implementation evidence cần nguồn khác và không được giả lập.

**KRACK-PAPER:** Mathy Vanhoef và Frank Piessens, “Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2”, CCS 2017 theo PDF. Full PDF truy cập được; đọc abstract/introduction/phạm vi affected implementations. Ý nghĩa: CCMP/WPA2 label không chứng minh đã patch; không xây kiểm tra khai thác hoặc IDS. Không gán DOI nếu chưa đối chiếu metadata xuất bản.

**LOCAL-10:** survey 2022 cung cấp bản đồ tính năng, không cung cấp calibrated security scale. **Crossref query mở rộng** về wireless security configuration assessment/explainability trả cả nghiên cứu không đúng trọng tâm và IDS/training; loại các mục đó, không liệt kê như nguồn đã đọc full text. Tìm từ khóa rồi kiểm tra chất lượng/relevance thay vì tăng số bài cho đủ.

## Cập nhật ảnh hưởng thiết kế

WFA v4.0 bao gồm Compatibility Mode/RSN overriding và suites mới; **không được mặc định chỉ thấy PSK trong RSNE là AP không hỗ trợ SAE**, hoặc MFPC=0 trong base RSNE chắc chắn là WPA3 sai. Parser giữ raw IEs + unknown suites; rule chỉ áp khi nhận diện mode/profile và có đủ evidence. Profiles không hỗ trợ phải ghi Unknown/Unsupported, không tạo FAIL giả.

Một phần full IEEE không truy cập và CISA/ACSC bị 403/timeout. Các khoảng trống này được công khai; primary WFA/Microsoft/RFC/NIST và tài liệu môn học đủ cho thiết kế cơ sở có giới hạn. Không dùng nội dung chưa đọc làm căn cứ rule.

## Bổ sung v0.2-draft

WFA-WPA3-V4 §2.2/2.3 xác nhận Only1/1, Transition1/0 trong beacon; §6.1 PDF24 yêu cầu server certificate validation cho WPA3 STA dùng EAP-TLS/TTLS/PEAP. Không suy client configuration từ beacon; áp dụng tương tự cho WPA2 là policy của dự án. PMF optional WPA2 là hardening, không FAIL vì có thể cải thiện.

ASUS-ADMIN-V02 FAQ1039292, updated08/06/2026, General2/3/7 và Advanced1/2 hỗ trợ rationale credential riêng, firmware, HTTPS và hạn chế WAN management. Đây là hướng dẫn vendor, không chuẩn phổ quát. Min12 là quy ước policy dự án để kiểm thử đơn giản, không yêu cầu ASUS/NIST/WPA; không nhận password thật hoặc đo entropy. Không kế thừa composition rule/bỏ qua cert warning/MAC filtering assurance hay IDS từ vendor.

BrowserHTTP400, FTC404, ACSCtimeout và OpenWrt bot challenge dù HTTP200 được ghi ở receipts v0.2, không dùng làm căn cứ. Quick/Advanced, grouping và maxseverity là design decisions, không yêu cầu tiêu chuẩn. Giữ12criteria/18rules, không xây Enterprise framework.
