Thông qua checkpoint Phase 2 ngày 07/12/2026: 12 criteria, 18 rules, Quick9/Advanced18, LOW/MEDIUM/HIGH. Severity và ngưỡng là policy dự án; đã được phép triển khai.

# Security Criteria Registry — v0.2-approved

Bản đã được người dùng duyệt và triển khai; mức rủi ro sử dụng nhãn MEDIUM. Giữ **12 tiêu chí và 18 Rule ID**, ưu tiên Windows/card Wi-Fi tích hợp. Phân biệt căn cứ kỹ thuật với chính sách dự án; không chứng nhận an toàn tuyệt đối hoặc phát hiện tấn công.

## Hai chế độ

| Chế độ | Đầu vào/phạm vi | Thiếu dữ liệu |
|---|---|---|
| **Quick Assessment** | Metadata quét của một BSSID; Native Wi-Fi ưu tiên, Netsh dự phòng. Không cần kết nối mạng đích, thông tin router hay AI | Chạy 9 rule Q; field thiếu → UNKNOWN. 9 rule chỉ Advanced → NOT_ASSESSED, không làm giảm completeness của Quick |
| **Advanced Assessment** | Bộ rule Quick + cấu hình người dùng nhập/import CSV/JSON/PCAP metadata qua TShark | Không bắt điền hết form; vẫn chạy và trả finding theo dữ liệu hiện có; field cần nhưng thiếu → UNKNOWN |

Advanced có thể dùng chỉ dữ liệu nhập/import nếu chưa quét được, với target và nguồn được ghi rõ. Quick không tự dùng thông tin quản trị đã lưu. Scapy/Nmap tùy chọn bổ sung **Local Network Context** khi kết nối đúng mạng và người dùng xác nhận quyền/phạm vi; không tự quét LAN trong hai chế độ và không tạo attack findings.

## Evidence và trạng thái thống nhất

Mỗi evidence giữ ID, target/field, raw/normalized, nguồn/công cụ/thời gian, availability và verification. **Observed** là công cụ quan sát; **reported** là người dùng/cấu hình khai báo; **verified** là dấu xác minh bổ sung, có ghi cách đối chiếu và thời gian. Capture import hợp lệ có thể là observed, JSON tự khai là reported; import/parser thành công không tự là verified. Không cần quy trình phê duyệt nhiều vai trò.

Giữ cả hai evidence khi xung đột; chọn nguồn áp dụng cần lý do và không xóa nguồn cũ. Unknown/Not Observed không trở thành false/disabled/0. Reported đủ điều kiện vẫn được đánh giá, nhưng không trình bày như đã xác minh.

| Rule status | Ý nghĩa |
|---|---|
| PASS | Đủ evidence đáp ứng **điều kiện hẹp của rule**, hoặc hoàn thành quan sát/kiểm tra hardening; không có nghĩa toàn mạng an toàn |
| FAIL | Có bằng chứng vi phạm yêu cầu kỹ thuật hoặc policy ghi rõ trong catalog; chỉ loại `requirement` tạo FAIL/severity |
| UNKNOWN | Applicability chưa rõ hoặc evidence cần thiết thiếu/invalid/xung đột/không hỗ trợ; dữ liệu cũ được nhắc xác minh, không tự đặt expiry |
| NOT_APPLICABLE | Có căn cứ rule không áp dụng cho cấu hình/context này; luôn ghi lý do |
| NOT_ASSESSED | Chưa chạy hoặc ngoài chế độ/phạm vi được chọn, ví dụ rule quản trị trong Quick |

Thứ tự: phạm vi → applicability → evidence → điều kiện. PASS cần đủ mọi điều kiện áp dụng. Một vi phạm độc lập đã biết đủ tạo FAIL dù subcheck khác còn UNKNOWN; conflict chỉ chặn kết luận phụ thuộc field đó. Không dùng N/A để che dữ liệu chưa biết.

Ba loại kết quả: `requirement` (kiểm tra yêu cầu), `hardening` (hợp lệ nhưng có thể tăng cường), `observation` (thông tin/giải thích). Hai loại sau severity=null, không vào risk. INFO/khuyến nghị không phải status hoặc mức rủi ro bổ sung.

## Registry

Q = Quick và Advanced; A = chỉ Advanced. B = cơ chế/yêu cầu mô tả trong nguồn; P = policy dự án; H = khuyến nghị tăng cường. Mọi severity là P. [Mapping công cụ/field](data_collection_mapping.md).

| Criterion ID / Name | Description / Rationale | Required evidence / Observable feature | Đáp ứng / vấn đề | Collection / Mode | Reference / Section | Limitations / Missing behavior | Related rules |
|---|---|---|---|---|---|---|---|
| C-OPEN — Link confidentiality | B: tách encryption khỏi authentication/end-to-end security | Protocol/auth + cipher hoặc complete security IE | Có encryption / traditional Open + NONE | Netsh/Native; Advanced capture/manual. Q | RFC-8110 §1,3,7; LOCAL-08 PDF14,20,23 | Open auth riêng không chứng minh plaintext; thiếu cipher→UNKNOWN; không kết luận TLS payload plaintext | WIFI-OPEN-001; WIFI-OWE-001 |
| C-PROT — Legacy protocol | B/P: WEP/WPA1 không thuộc baseline hiện đại của dự án | Protocol/IE/AKM/cipher đúng phiên bản | Không cung cấp legacy / WEP/WPA1 offered | Netsh/Native; Advanced import/manual. Q | NIST-97 ES,§3–4,7; LOCAL-08 PDF26,31,50; WFA-WPA3-V4 §2.5,3.4 | Label WPA2/3 không PASS toàn mạng; nhóm `legacy_link` tránh lặp cipher; unknown version→UNKNOWN | WIFI-PROT-001; WIFI-PROT-002 |
| C-AUTH — Authentication mode | B: PSK/SAE/802.1X/OWE; P: nhu cầu WPA3-only | Mode/AKM; context; `require_wpa3_only` trong Advanced | Mode phù hợp / WPA2 fallback trái policy đã chọn | Netsh label hạn chế; Native/IE; manual policy. Q quan sát, A policy | WFA-WPA3-V4 §1.4,2–3,5,15; RFC-8110 §7 | Transition không tự lỗi; profile mới/override không hiểu→UNKNOWN, không triển khai toàn bộ profiles | WIFI-MODE-001; WIFI-OWE-001; WIFI-ENT-001 |
| C-ENC — Data cipher suites | B: xem pairwise và group, không chỉ chữ AES | Full suite list/group hoặc legacy summary rõ ràng | Modern suites phù hợp / WEP,TKIP kể cả mixed | Netsh nhận diện legacy summary; Native/IE; Advanced capture/manual. Q | NIST-97 ES,§4.3; LOCAL-08 PDF49–50; WFA-WPA3-V4 §2.5,3.5,5 | PASS cần đủ group/pairwise; AES summary không tự CCMP; ENC-002 không FAIL lặp | WIFI-ENC-001; WIFI-ENC-002 |
| C-PMF — Management frame protection | B: mode-specific WPA3; H: PMF cho WPA2 | Supported mode/profile + MFPC/MFPR | Theo mode / thiếu PMF bắt buộc; WPA2 optional là hardening | Native RSN; Advanced capture/manual; Netsh không đủ. Q | WFA-WPA3-V4 §2.2–2.4,3.2–3.5; WFA-SEC PMF; LOCAL-08 PDF19 | WPA2 valid0/0,1/0→PASS+gợi ý, không FAIL/risk; missing/invalid0/1/unsupported→UNKNOWN | WIFI-PMF-001; WIFI-PMF-002 |
| C-WPS — Provisioning exposure | B: PIN external registrar khác PBC/advertisement; P: tránh PIN | Advertised/methods; PIN registrar status từ router | PIN disabled / enabled cần xử lý theo policy | Native vendor IE/TShark advertisement; manual/import PIN. Q quan sát, A PIN | CERT-WPS VU#723755 Overview/Solution; MS-BSS-ENTRY | Missing IE không disabled; advertised không chứng minh PIN active/exploitable; thiếu status→UNKNOWN | WIFI-WPS-001; WIFI-WPS-002 |
| C-PASS — Wi-Fi password policy | P: kiểm tra policy, không đánh giá password thật | Shared-passphrase mode; `password_unique_nondefault`, `password_min_length`, `password_avoids_common` | Unique/nondefault, min≥12, tránh chuỗi phổ biến / policy không đạt | Manual/config import đã bỏ secret. A | LOCAL-06 PDF25–28; NIST-153 §2.2; ASUS-ADMIN-V02 General2 | **Min12 là P, không chuẩn WPA/NIST**; không entropy/actual password; raw PSK khác passphrase→UNKNOWN nếu chưa hỗ trợ | WIFI-PASS-001 |
| C-ADMIN — Management access | B/P: credential quản trị riêng và protected transport | Shared factory admin status; web admin enabled; local transport HTTPS/HTTP/other | Không public shared default; HTTPS / shared default hoặc dùng HTTP quản trị | Manual/router config import. A | LOCAL-08 PDF6,18; NIST-153 §2.2; ASUS-ADMIN-V02 General2,Advanced1 | Unique per-device factory khác shared default; HTTPS không chứng minh toàn bộ TLS/cert; không login scan/auto-ignore cert; missing→UNKNOWN | WIFI-ADMIN-001 |
| C-FW — Firmware maintenance | B: protocol label không chứng minh patched | Model/version + vendor support/security-update status, source/time | Security updates current / known pending security update hoặc hết hỗ trợ | Manual/vendor/config import. A | NIST-153 §2.2; KRACK-PAPER/DRAGON-PAPER introduction | Version-only→UNKNOWN; feature update không tự là security issue; không gán CVE | WIFI-ADMIN-002 |
| C-ISO — Segregation | B: guest/internal; P: client isolation theo nhu cầu | Guest enabled/isolation; client isolation required/setting | Đúng context / guest vào internal hoặc trái isolation policy | Manual/config import. A | NIST-153 §2.1.2 | Không bắt mọi nhà bật client isolation; SSID Guest không evidence; applicability missing→UNKNOWN | WIFI-ISO-001; WIFI-ISO-002 |
| C-REMOTE — WAN management exposure | P: chỉ mở khi cần và giới hạn nguồn | WAN admin enabled/needed/source restricted | Disabled hoặc justified+restricted / unnecessary hoặc unrestricted | Manual/config import; Nmap LAN chỉ context. A | LOCAL-06 PDF30; NIST-153 §2.2; ASUS-ADMIN-V02 General7,Advanced2 | Không suy WAN exposure từ local port; credential/transport thuộc ADMIN, không lặp; missing→UNKNOWN | WIFI-REMOTE-001 |
| C-ENT — Enterprise server validation | B/P: vài kiểm tra EAP/cert cốt lõi | Enterprise + supported TLS-based EAP; validation/trust restriction | Validation/trust phù hợp / disabled hoặc accept-any-server | Manual client/router config import không secret. A | WFA-WPA3-V4 §6.1 (WPA3 STA); LOCAL-08 PDF37–48,58; LOCAL-05 PDF23–25 | Chuẩn nói về client, beacon không cho setting client; Enterprise label-only/unsupported method→UNKNOWN | WIFI-ENT-001 |

RSSI/channel/hidden SSID/PHY cũ/device count/unknown vendor/open port không tạo severity. Hướng dẫn federal/enterprise hoặc một hãng không tự trở thành yêu cầu phổ quát.

## Thay đổi từ v0.1

Giữ 12 tiêu chí; tách Q/A, status và nguồn/xác minh; tách requirement/hardening/observation. C-PASS bổ sung length/unique/common policy, C-ADMIN bổ sung web transport; Enterprise giới hạn ở server validation. Profile mới giữ Unknown thay vì xây subsystem phức tạp. Chi tiết: [catalog](security_rules_catalog.md), [risk proposal](risk_classification_research.md).
