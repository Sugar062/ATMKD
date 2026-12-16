# Security assessment methodology

Collector cung cấp bằng chứng quan sát, không chấm điểm rủi ro và không chứng nhận Wi-Fi an toàn. Scanner summary, AP advertisement, connection event và thông tin quản trị do người dùng khai báo là các nguồn khác nhau. Không dùng sự vắng mặt trong một capture để khẳng định tính năng bị vô hiệu hóa.

| Security Criterion | Observable Evidence | Evidence Source | Limitations |
|---|---|---|---|
| Security Protocol | Privacy capability, WPA IE, RSN IE và version | Beacon/Probe Response; wlan.fixed.capabilities.privacy, wlan.wfa.ie.wpa.*, wlan.rsn.* | Nhãn scan sơ bộ không chứng minh cấu hình hoàn chỉnh; Privacy không phân biệt WEP/WPA nếu thiếu IE |
| Group/Pairwise Cipher | OUI/type của group và danh sách pairwise suites | RSN/WPA IE qua TShark allowlist | Offered suites khác negotiated cipher; unknown OUI/type giữ unknown |
| Authentication/AKM | PSK, SAE, 802.1X, FT, OWE hoặc suite chưa biết | RSN/WPA AKM OUI/type | Không chứng minh xác thực đã hoàn thành, kiểm tra certificate hoặc backend RADIUS |
| PMF | MFPC, MFPR, group management cipher nếu có | RSN capabilities/GMCS | Bits thiếu là unknown; không chứng minh mọi client thực thi PMF |
| WPS | Advertisement và các attributes được parser hỗ trợ | wps.version/state/config_methods/selected_registrar/... | Quảng bá không chứng minh PIN enrollment đang bật; không suy ra PIN/mật khẩu |
| RSNX/SAE | RSN extension, SAE H2E/PK nếu TShark có field | wlan.rsnx.* | Hỗ trợ tùy bản TShark; absence không xác nhận disabled; không chứng minh khả năng chống mọi tấn công |
| Legacy Compatibility | WPA IE, legacy cipher/AKM và các variants | Toàn bộ advertised_security variants và observation counts | Một sample không chứng minh không còn chế độ legacy ở AP khác/band khác |
| Password Security | Không quan sát trực tiếp | missing_information.password_strength | Không suy ra độ dài/độ mạnh/default/reuse từ Beacon hoặc AKM PSK |
| Firmware Security | Không xác định | missing_information.firmware | Vendor/MAC/WPS không chứng minh firmware version hoặc bản vá; cần bằng chứng quản trị độc lập |
| Router Administration | Không xác định | missing_information.router_admin_state | Không suy ra mật khẩu admin, WAN admin, HTTPS hoặc policy từ capture thụ động |
| Network Isolation | Không xác định | Knowledge về giới hạn isolation | Beacon không chứng minh guest/client isolation, VLAN hoặc firewall; cần bài test riêng được phép |
| Radio/Network Identity | SSID, BSSID, channel, frequency, band, RSSI, Beacon interval | wlan.ssid/bssid/ds, radio/radiotap, wlan.fixed.beacon | Hidden/invalid SSID giữ trạng thái thật; RSSI phụ thuộc card/vị trí; channel scan có thể stale |
| Frame Statistics | Management/control/data, Beacon/Probe Response/auth/assoc, protected/retry, duration | Shared classification + frame time/type metadata | Live chỉ Beacon nên thống kê client/control/data không được quan sát; số 0 trong sample không có nghĩa mạng không có traffic |
| Evidence Quality | Advertisement counts, variants, conflicts, missing fields, malformed/truncated, references | Full extensions.evidence_quality, manifest, compact counts/references | Ready chỉ là đủ đầu vào; một sample một kênh không đại diện toàn mạng, AP giả có thể quảng bá cùng BSSID |

Full Evidence có source ID, capture fingerprint cục bộ, frame ranges và thời điểm để kiểm chứng. Compact gom frame giống nhau theo cấu hình, giữ counts/variants/unknown/conflicts/evidence IDs và limitations, không giữ hàng trăm bản frame trùng lặp. Sharing projection xóa identifiers theo hướng dẫn Collector. Không bù dữ liệu thiếu, không tạo kết luận LOW/MEDIUM/HIGH trong preprocessing hoặc retrieval.

Level 2 bổ sung Probe Response và một tập giới hạn metadata quản lý đã giảm dữ liệu. Tách quảng bá, yêu cầu từ trạm và status hoặc reason quan sát được. Yêu cầu Association, phản hồi status 0 và Action SA Query riêng lẻ đều thiếu căn cứ để kết luận kết nối hoàn tất hoặc PMF đã thương lượng. Disconnect là sự kiện có reason code trong frame, thiếu căn cứ để quy thành tấn công. Snapshot 4096 byte có thể cắt quảng bá lớn. Chất lượng quảng bá được đánh giá từ dữ kiện giải mã được, độc lập với mức độ đầy đủ của các sự kiện kết nối. Security variants có thể đến từ thay đổi cấu hình, frames lỗi, spoofing hoặc khác biệt quan sát; cần điều tra, không gắn sẵn nhãn tấn công.

## Rubric 1.1 dùng trong AI Input

[Rubric thực thi](../processing/methodology.py) được gắn vào Compact Evidence theo phiên bản. Technical Rules nêu dữ kiện, điều kiện áp dụng, kiểm tra phù hợp có điều kiện, khuyến nghị hardening và các điểm mâu thuẫn. Rules không chấm tổng thể và không thay kết luận của model. Model nêu risk scenario, likelihood và impact trong phạm vi chứng cứ, giải thích bất định và có thể phản biện rule bằng Evidence ID và Knowledge ID. Kết luận AI không ghi đè các kiểm tra gốc.

| Trạng thái | Cách áp dụng trong phạm vi công bố cấu hình |
|---|---|
| LOW | Có một mối quan ngại nhỏ với căn cứ cụ thể và tác động giới hạn. Nhãn WPA3 hoặc không tìm thấy vấn đề trong mẫu không tự tạo LOW. |
| MEDIUM | Có điểm yếu cấu hình đã quan sát làm giảm đáng kể một bảo vệ liên quan trong kịch bản khả dĩ với tác động giới hạn. Nêu điều kiện cần để điểm yếu trở thành rủi ro. |
| HIGH | Bằng chứng trực tiếp xác lập khoảng trống bảo vệ nghiêm trọng trong phạm vi, kèm điều kiện phơi nhiễm khả dĩ và tác động đáng kể. |
| INSUFFICIENT_EVIDENCE | Không đủ căn cứ để gán mức. Có thể vẫn báo facts, điểm tích cực giới hạn và khuyến nghị kiểm tra tiếp. |

`evidence_state` mô tả mức đủ chứng cứ tách khỏi risk. EVIDENCE_READY thể hiện qua kiểm tra chất lượng Collector; một mẫu đầy đủ để đọc RSN vẫn không đủ để đánh giá network isolation, quản trị, mật khẩu, firmware, WPS PIN hay negotiated security. RSSI, lượng frame và việc không quan sát thấy tấn công không dùng để suy mức độ an toàn. Không tính điểm độ tin cậy giả từ số frame.

Căn cứ phân biệt likelihood và impact dựa trên [NIST SP 800-30 Rev. 1, Chương 2 và Tasks 2-4 đến 2-6](https://csrc.nist.gov/pubs/sp/800/30/r1/final). Nhãn LOW/MEDIUM/HIGH là chính sách dự án trong phạm vi quảng bá, không phải điểm NIST hay chứng nhận. So sánh WPA3-Personal Only, Transition, Compatibility và RSN overriding theo [Wi-Fi Alliance WPA3 v4.0 §§2.2–2.5 và §15](https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf). Chỉ đánh giá điều khoản có điều kiện ứng dụng đủ rõ.

Validator kiểm cấu trúc, refs, quan hệ dữ liệu có thể kiểm bằng máy và tính nhất quán tối thiểu. Các nhận định bằng văn xuôi và mức độ rủi ro cần đánh giá độc lập với cấu hình thực và nguồn chính thống. Cơ sở parser là [Wireshark WLAN field reference](https://www.wireshark.org/docs/dfref/w/wlan.html). Nguồn và trạng thái hiệu lực của từng topic được ghi trong [Knowledge Base](../knowledge_base/index.json).

## Phạm vi Connected Assessment

Áp dụng rubric hiện có cho đúng BSSID và đúng phiên của USB đã được xác minh. Tách các trường quảng bá, dữ kiện kết nối, cấu hình hệ điều hành và chính sách do người dùng nêu. Khi công cụ chỉ có trạng thái association hoặc dữ liệu profile, để trống giá trị thương lượng chưa xác minh. Không dùng xác thực thất bại để suy ra mật khẩu yếu, sai mật khẩu chắc chắn hay rủi ro mạng.

DHCP, DNS, prefix, gateway và route mô tả cấu hình có sẵn trong phiên. Chúng không chứng minh được nguồn cấp cấu hình, bảo vệ DNS, truy cập Internet hay xác thực portal. Quảng bá thông tin portal có phạm vi của một tùy chọn quan sát được. [IETF RFC 2131, mục 7](https://www.rfc-editor.org/rfc/rfc2131.html#section-7), [IETF RFC 4033, mục 3–4](https://www.rfc-editor.org/rfc/rfc4033.html#section-3), [IETF RFC 4861, mục 11](https://www.rfc-editor.org/rfc/rfc4861.html#section-11), [IETF RFC 8910](https://www.rfc-editor.org/rfc/rfc8910.html).

Với phép thử tùy chọn, ghi riêng mạng nguồn, đích đã được phép và chính sách dự kiến. Chỉ kết luận khả năng tiếp cận của đích trong mẫu. Khi đích có thể truy cập dù chính sách ghi phải chặn, mô tả sự khác biệt với dẫn chứng và đánh giá ảnh hưởng trong phạm vi đó. Khi thiếu đối chứng, endpoint hoặc route được xác minh, dùng `not_assessed` hoặc giữ bất định. TCP kết nối được không chứng minh danh tính dịch vụ, truy cập quản trị, phơi nhiễm Internet hay lỗ hổng. [NIST SP 800-207, mục 2](https://csrc.nist.gov/pubs/sp/800/207/final), [CISA BOD 23-02](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/35fc39d).
