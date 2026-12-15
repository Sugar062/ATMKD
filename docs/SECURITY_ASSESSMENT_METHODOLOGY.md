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

Import có thể bao gồm Probe Response, authentication/association metadata nếu người dùng có quyền xử lý; các event đó không tự chứng minh negotiated security. Live chỉ Beacon để giảm thu thập định danh client và thông tin xác thực. Snapshot 4096 byte có thể cắt quảng bá lớn; trường truncated làm evidence partial. Security variants có thể đến từ thay đổi cấu hình, frames lỗi, spoofing hoặc khác biệt quan sát; cần điều tra, không gắn sẵn nhãn tấn công.

Đánh giá của AI sau này cần trích Evidence ID và Knowledge ID hợp lệ, phân biệt unknown với disabled, nêu giới hạn sample. Kết quả được output validator kiểm tra cấu trúc và references; validator không chứng minh mô hình suy luận đúng. Những mục password, firmware, administration, isolation cần một nguồn quản trị/test riêng ngoài phạm vi Collector.

Cơ sở parser: [Wireshark WLAN field reference](https://www.wireshark.org/docs/dfref/w/wlan.html), [dumpcap capture options](https://www.wireshark.org/docs/man-pages/dumpcap.html). Nguồn kiến thức chi tiết giữ nguyên trong `knowledge_base/index.json` và các topic, không dùng model cho retrieval.
