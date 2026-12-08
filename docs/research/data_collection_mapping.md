> Mapping đã được triển khai; Native/Netsh22BSSID trên máy Windows hiện tại. Scapy có nhưng Npcap/TShark/Nmap chưa có, các adapter tùy chọn chưa live; xem12_data_collection.md.

# Data Collection Capability Matrix — v0.2-draft

Kết quả nghiên cứu 07/12/2026, không cam kết mọi field trên card tích hợp. `Có*` = API/tool có khả năng khi driver/frame/phiên bản cho phép; `Không` = không là nguồn thích hợp; `Manual` = cần nguồn router/quản trị. Độ tin cậy của metadata chỉ là cấu hình **quảng bá**, chưa xác thực AP/triển khai.

| Security Feature | Netsh | Native Wi-Fi API | Scapy | TShark | Nmap | Manual | Requires Connection | Requires Administrator | Requires Monitor Mode | Additional Hardware | Reliability | Limitations |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SSID/BSSID | Có | Có* | Capture802.11* | File802.11* | Không | Có | Không | Thường không, location có thể cần | Không cho Native/Netsh | Không cho cơ bản | OS/AP quảng bá | Hidden/bytes/non-UTF8; BSSID không chứng minh chủ sở hữu |
| Auth/protocol summary | Có* | Available list/IE* | Capture* | IE* | Không | Có | Không | Như trên | Chỉ Scapy live802.11 | Driver-dependent | Nhãn tóm tắt thấp hơn full IE | Không tạo PSK/SAE chỉ từ WPA3 string |
| Pairwise/group/AKM | Cipher summary thôi | RSN/WPA IE* | Capture* | RSN IE* | Không | Có | Không | Không cho Native; capture tùy | Live802.11 thường cần | Không cho Native; capture tùy | Chi tiết quảng bá | Unsupported suite/RSN override → Unknown |
| PMF MFPC/MFPR | Không | RSN capabilities* | Capture* | Có fields* | Không | Có | Không | Như trên | Không cho Native/offline | Không cho Native | Bits quảng bá | Capable khác Required; mode/profile-dependent |
| WPS advertised/config methods | Không | Vendor IE* | Capture* | WPS IE* | Không | Có | Không | Như trên | Capture tùy | Driver-dependent | Bằng chứng quảng bá | Không chứng minh PIN registrar đang hoạt động/lockout |
| WPS PIN enabled/disabled verified | Không | Không đủ | Không đủ | Không đủ | Không | Có | Router admin source | Router authorization | Không | Không | Phụ thuộc xác minh manual | Missing IE không là disabled |
| Signal/RSSI | %; dBm ước lượng | RSSI driver dBm* | Capture radiotap* | Khi capture có radio metadata | Không | Có | Không | Như trên | Tùy capture | Không cho cơ bản | Đo tại thời điểm/vị trí | Không là security criterion |
| Channel/frequency/band/PHY | Channel/radio tùy output | Center kHz/PHY/IE* | Radio/IE* | Metadata* | Không | Có | Không | Như trên | Không cho Native | Không | Nguồn/đơn vị cần rõ | Không suy band chỉ từ channel thiếu ngữ cảnh |
| Local IP/MAC/interface/devices | Không từ nearby command | Current connection context, không client list | ARP local* | Chỉ hosts xuất hiện trong file | Host discovery* | Có | Có, mạng được phép | Scapy/Nmap tùy driver/mode | Không cho ARP | Npcap có thể cần | Incomplete inventory | Interface/subnet thực, không đoán /24 hoặc gán SSID |
| Hostname/vendor | Không | Không | DNS/OUI bổ trợ | Nếu có evidence phù hợp | Best effort* | Có | Local scope để query | Tùy | Không | Không | Gợi ý nhận diện | Randomized MAC/unknown vendor không attacker |
| Basic services | Không | Không | Không dùng trong adapter này | Chỉ quan sát được | Có* | Có | Có, confirmed targets | Tùy loại scan | Không | Không | Port/service observation | Không chứng minh CVE; không NSE/exploit |
| Password policy | Không | Không | Không | Không | Không | Có | Không bắt buộc | Router/config source | Không | Không | Reported/verified | Không thu hoặc đo mật khẩu thật |
| Default admin credentials | Không | Không | Không | Không | Không | Có | Không bắt buộc | Router/config source | Không | Không | Reported/verified | Không thử đăng nhập/brute force |
| Firmware version/update/support | Không | Không đáng tin tổng quát | Không | Không tổng quát | Banner không đủ | Có | Không bắt buộc | Router/vendor evidence | Không | Không | Version-specific | Không suy patch status từ nhãn WPA |
| Guest/client isolation | Không | Không | Không kiểm chứng trong scope này | Không đủ | Không đủ | Có | Không bắt buộc | Router/config source | Không | Không | Reported/verified | Không dùng active bypass/probe để khẳng định |
| Remote administration | Không | Không | Không | Không đủ | Cổng local không chứng minh WAN exposure | Có | Không bắt buộc | Router/config source | Không | Không | Context needed | Enabled không luôn vulnerability; need/ACL/TLS/MFA |
| Enterprise EAP/cert validation | Label Enterprise thôi | AKM thôi | Không đủ qua nearby | Beacon không đủ | Không | Có | Không bắt buộc | Authorized config/profile | Không | Không | Scoped config | Không tự lấy credentials/profiles có secret |

## Phân nhóm thực hành

Tự động xung quanh: SSID/BSSID, signal/channel, auth/cipher summary; IE khi Native trả. Khi connected+authorized: interface/subnet và local devices/service context. Từ capture phù hợp: beacon/probe metadata, radio/RSN/PMF, không phải mọi Ethernet/IP PCAP. Cần quản trị/manual: password policy/default credentials/firmware/isolation/remote/Enterprise details. Không khả thi bằng scan cơ bản: password strength thực tế, assurance firmware patched, đầy đủ client list của mạng chưa kết nối, xác nhận không tấn công.

## Kiểm chứng laptop hiện tại

Windows11 build26200, Realtek RTL8852BE WiFi6 PCIe Up. Netsh parser gốc thu **54 records BSSID** (đã ẩn identifiers trong receipts); chưa đối chiếu từng field hoặc chứng minh unique APs. `wlanapi.dll` load được, **chưa gọi Native scan/BSS parser**. TShark/Nmap không trong PATH; Npcap default installer path không thấy và Scapy import cảnh báo không libpcap provider. Không coi path check là kiểm tra toàn máy. Chưa ARP/service scan, chưa monitor mode, chưa cài tool hệ thống.

Nguồn: MS-SCAN/MS-BSS/MS-BSS-ENTRY/MS-LOCATION, NPCAP, SCAPY, NMAP, TSHARK/WS-WLAN, WFA-WPA3-V4, RFC-8110; xem research matrix. Capability phải được báo theo từng adapter/field, không chỉ flag chung “installed”.

## Data Collection Mapping — v0.2-draft

Q = Quick + Advanced; A = chỉ Advanced. Bảng capability ở trên là khả năng công cụ, bảng dưới đây là **field thực sự dùng cho criteria**. Không tích hợp thêm công cụ hoặc yêu cầu phần cứng ngoài phạm vi.

| Criterion | Mode | Netsh | Native Wi-Fi API | TShark / PCAP import (Advanced) | Scapy / Nmap tùy chọn | Manual / config import (Advanced) |
|---|---|---|---|---|---|---|
| C-OPEN | Q | Auth+cipher summary có thể phân biệt traditional Open/NONE | BSS/security IEs khi hợp lệ | Beacon/probe security metadata; không Ethernet-only | Không dùng cho rule | Protocol/cipher, giữ reported |
| C-PROT | Q | Protocol label nhận diện được | WPA/RSN suites khi có | WPA/RSN IE | Không dùng cho rule | Protocol/mode do cấu hình cung cấp |
| C-AUTH | Q quan sát; A policy | Nhãn Personal/Enterprise, không full AKM/context | AKM/mode, unknown suite giữ nguyên | AKM/cipher/profile có hỗ trợ | Chỉ connection/device context, không authentication policy | Context home/public/small office; require_wpa3_only; không mặc định false |
| C-ENC | Q | Legacy cipher summary dùng phát hiện WEP/TKIP; AES/CCMP summary không full group | Pairwise/group suites từ IE, nếu thiếu thì UNKNOWN | Full relevant suites nếu frame có | Không dùng cho rule | Pairwise/group theo router setting |
| C-PMF | Q | Không đủ | MFPC/MFPR + supported mode | RSN capabilities, mode metadata | Không dùng cho rule | Trạng thái PMF theo đúng mode, không chỉ enabled string mơ hồ |
| C-WPS | Q advertisement; A PIN | Không đủ | Vendor WPS IE nếu có, không chứng minh PIN-active | WPS advertisement/config methods | Không PIN probe/Nmap WPS script | PIN external registrar enabled/disabled/unknown; PBC riêng |
| C-PASS | A | Không | Không | Không | Không | password_unique_nondefault; password_min_length của policy; password_avoids_common; không actual password |
| C-ADMIN | A | Không | Không | Không suy từ capture | Không thử login hoặc xác định default password; port chỉ context | Shared public factory admin? Web admin enabled? Transport HTTPS/HTTP/other? |
| C-FW | A | Không | Không suy firmware router từ radio metadata | Không đủ | Service banner không chứng minh patch/support | Model/version + vendor support/security-update status + nguồn/thời điểm |
| C-ISO | A | Không | Không | Không đủ | Không bypass/isolation probing | Guest enabled/isolation; client isolation required/setting |
| C-REMOTE | A | Không | Không | Không đủ | Local port không chứng minh WAN exposure | WAN management enabled/needed/source restricted |
| C-ENT | A | Nhãn Enterprise chỉ xác định có thể áp dụng | AKM không cho EAP method/client trust policy | Beacon không đủ | Không thu EAP credentials/client secrets | Supported TLS-based EAP method, server validation và trust restriction |

### Workflow thực tế trên Windows

1. Quick: chọn BSSID/interface → Native scan có timeout/freshness → Netsh fallback khi cần → normalize → 9 rule Q. Netsh-only vẫn đánh giá được nhưng PMF/full suites có thể UNKNOWN; không tự gán giá trị tốt.
2. Advanced: cùng dữ liệu trên + form tùy chọn/import preview → xác nhận target/time → normalize/giữ conflicts → 18 rule trong scope. Không có minimum số field quản trị để mở nút Run Assessment. Dữ liệu import/manual không tự verified.
3. Local Network Context là thao tác riêng: kiểm tra connection/interface/subnet và quyền trước Scapy/Nmap; không gán LAN hiện tại cho AP chưa kết nối. Unknown device/open port không tăng configuration risk.
4. TShark đọc offline file có IEEE802.11 management frames; không tự capture/monitor mode, không cài Npcap. Capture thiếu linktype/frames phù hợp trả insufficient metadata. Raw PCAP không đưa lên AI.

### Dữ liệu riêng tư

Form hỏi policy hoặc trạng thái, không có ô nhập Wi-Fi/admin password. Chỉ nhập **độ dài tối thiểu của chính sách**, không cần nhập độ dài/password đang dùng. Router export có secret phải được người dùng loại secret trước import; importer chỉ nhận fields allowlist, không lưu/log full router export. BSSID/SSID/IP/MAC/hostname, raw capture và notes bị loại khỏi AI payload mặc định. AI nhận metadata cần thiết, policy flags, findings và context đã preview/xác nhận.

Observed/reported là nguồn nội dung, verified là cờ xác minh có ghi chú. Capture import quan sát được → observed; JSON/CSV khai cấu hình → reported, trừ khi có provenance hợp lệ khác. Không cho trường verification=true tự khai trong file biến thành verified; người dùng phải xác nhận cách đối chiếu. Không cần hệ thống ký/chấm trust score hay workflow phê duyệt doanh nghiệp.
