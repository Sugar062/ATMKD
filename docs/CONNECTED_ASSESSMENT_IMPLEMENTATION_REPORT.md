# Báo cáo triển khai Connected Assessment

> Update 2026-12-16: hardware testing exposed replacement of a supplied wrong credential when using NOT_SAVED. The current volatile/client-bound profile uses psk-flags=0 for NM-memory ownership, disables WPS and verifies secret consistency on its own temporary profile. Transient NEED_AUTH is allowed; a timeout in NEED_AUTH is authentication_unconfirmed. Cleanup additionally waits for the selected USB to become idle, and parent cancellation preserves InterruptedError. See ghi chép điều tra cục bộ. The design text and results below describe the historical implementation unless superseded by that report.

Mốc HEAD là `0e00d1a88b6e674cba0b83c8e6937b4b86a62f35` trên `feature/advanced-passive`. Working tree đã có Level 2 và bản sửa staging/capture rỗng. Tiếp tục phát triển ngay trên working tree đó.

## Luồng sử dụng và lưu trữ

Hộp thoại **Start Assessment** hiển thị AP, BSSID, Security, USB, mode, thời lượng và xác nhận quyền. **Passive Assessment** chạy Level 2. **Connected Assessment** sử dụng cùng lượt Passive trước, sau khi helper xác nhận USB trở về Managed mới thử kết nối. Phần Password được bật khi cần. Mạng Open hỗ trợ không mật khẩu. Connected hiện chỉ hỗ trợ SSID hiển thị, Open và WPA/WPA2/WPA3 Personal mà NetworkManager/driver có thể cấu hình. Enterprise, WEP, OWE và các phương thức khác báo chưa hỗ trợ.

Sau khi thu thụ động, worker kiểm lại USB vật lý, trạng thái idle/managed, SSID, BSSID và tần số theo metadata NetworkManager. Nếu cache chưa có AP mới, worker yêu cầu làm mới theo đúng SSID đã chọn. Khi kết nối, worker xác minh active connection thuộc USB và trùng BSSID/tần số yêu cầu. Dữ kiện được lấy từ phiên kết nối này rồi profile tạm bị ngắt và dọn. Pipeline hiện có chuẩn hóa, truy xuất Knowledge và lưu input. Kết nối không hoàn thành vẫn công bố Passive Evidence hợp lệ, với trạng thái Connected riêng. Hủy toàn phiên chuyển vào `Failed_Assessments` theo quy trình hiện tại.

Sáu tệp chính, tên thư mục theo SSID/thời gian/ShortID và Assessment Storage Location giữ nguyên. PCAPNG chỉ chứa dữ liệu của giai đoạn Passive. Bộ sau thu vẫn ghi ở staging và chỉ công bố sau xác minh. Xem [hộp thoại](../gui/assessment_dialog.py), [quy trình ứng dụng](../application/wifi_evidence/workflow.py) và [NetworkManager worker](../collector/connected_nm.py).

## Bảo vệ kết nối và mật khẩu

- Worker chỉ gọi activation trên D-Bus object của USB đã chọn. Profile có BSSID khóa cứng, `autoconnect=false`, giữ MAC, cấu hình dual-stack với `never-default`, bỏ DNS/routes tự cấp khỏi cấu hình hệ thống, tắt mDNS/LLMNR và đặt routes vào bảng riêng. Rule có điều kiện `oifname` USB, nên mặc định ứng dụng bình thường vẫn dùng route hiện có. Worker kiểm lại default routes, trạng thái default của activation và cấu hình DNS do NetworkManager xuất ra. Cleanup chỉ tác động profile được tạo trong phiên.
- Profile dùng `persist=volatile` và `bind-activation=dbus-client`. App xóa profile theo D-Bus path do activation trả về và kiểm tra cleanup. Khi tiến trình rời D-Bus, NetworkManager có cơ chế thu hồi phiên. `psk-flags=not-saved`. Mật khẩu chuyển từ GUI qua anonymous stdin pipe sang worker và gửi D-Bus. Worker không in đối số hoặc lỗi chi tiết của D-Bus. Password bị xóa khỏi trạng thái GUI và request khi dùng xong. Có bản sao tạm trong bộ nhớ của GUI, worker và thành phần xác thực hệ thống.
- Các phép thử TCP đều tùy chọn. Mỗi loại chỉ nhận một IP literal và một cổng được xác nhận. Worker yêu cầu đích on-link, route đúng bảng và USB, socket bind USB và địa chỉ nguồn của USB, rồi chỉ thử TCP connect có timeout. Không gửi dữ liệu ứng dụng, truy vấn DNS, truy cập URL portal, đăng nhập quản trị hoặc tìm thêm đích. Khi thiếu route xác minh được, giữ `not_assessed` và không mở socket. Một timeout hoặc refusal chỉ là quan sát, chưa đủ xác nhận isolation.

Hành vi profile, route và quyền secret dựa trên tài liệu D-Bus và settings NetworkManager. Bản cài Ubuntu dùng System Python và Gio, tách với venv của ứng dụng. [NetworkManager D-Bus API](https://networkmanager.pages.freedesktop.org/NetworkManager/NetworkManager/gdbus-org.freedesktop.NetworkManager.html), [NetworkManager D-Bus settings](https://networkmanager.pages.freedesktop.org/NetworkManager/NetworkManager/nm-settings-dbus.html).

## Bằng chứng, hợp đồng và AI

Full Evidence lưu metadata định danh cần cho người dùng tại chỗ, gồm BSSID đã xác minh, địa chỉ/prefix USB, thông tin DHCP có sẵn, DNS, gateway, route và endpoint thử. Compact Evidence và AI Input chỉ giữ trạng thái, giá trị bảo mật có căn cứ, số liệu giảm định danh và Evidence IDs. Chúng không mang địa chỉ hay mật khẩu. Gói chia sẻ cũng bỏ phần `local` của Full Evidence. Các nguồn được phân biệt theo quan sát Passive, phiên kết nối USB, metadata hệ điều hành, phép thử được cấp phép và kỳ vọng do người dùng khai báo.

Contract context Connected là `1.3.0`. Context và dữ liệu Level 1/2 vẫn đọc được. Provider interface và envelope AI Output giữ nguyên. Prompt và validator dùng typed claim cho quan sát Connected. Một kết luận risk từ phép thử chỉ đủ điều kiện khi đường đi thực sự reachable và chính sách được khai báo là blocked, với các refs tương ứng. Severity do AI đánh giá theo rubric và kịch bản trong phạm vi đó.

Knowledge Base bổ sung 10 topic. Retriever chỉ chọn kiến thức kết nối phù hợp với dữ kiện, đồng thời luôn cung cấp giới hạn đối với hồ sơ Connected. Nguồn kỹ thuật chính gồm IEEE 802.11-2024, IETF RFC 2131, RFC 9915, RFC 4033, RFC 4861, RFC 8910, NIST SP 800-153, NIST SP 800-207 và CISA BOD 23-02. Điều khoản IEEE chi tiết chưa được xác minh nên topic không gán số điều khoản. CISA BOD được dùng để phân biệt phơi nhiễm quản trị trên Internet với khả năng tiếp cận tại chỗ. Xem [Knowledge index](../knowledge_base/index.json), [rubric](SECURITY_ASSESSMENT_METHODOLOGY.md) và [AI Integration Guide](AI_INTEGRATION_GUIDE.md).

## Kiểm thử và giới hạn

Toàn bộ automated suite đạt **384/384**, gồm 360 bài hiện có tại thời điểm bắt đầu và 24 bài được thêm cho Connected. Đã kiểm mock thành công/thất bại/hủy, Open, Enterprise, AP không sẵn sàng và BSSID sai, thiếu DHCP/DNS, lỗi chuyển mode, route guard, cleanup, bảo mật input và xuất dữ liệu. Một test xác minh D-Bus profile có cú pháp hợp lệ bằng libnm Ubuntu mà không kích hoạt profile. Toàn bộ 134 tệp Assessment hiện có giữ nguyên đường dẫn và SHA-256 qua hai thư mục lưu trữ.

Chưa nghiệm thu kết nối Wi-Fi, cấp lease hoặc bảo toàn Internet trên thiết bị thật. Phiên chưa suy ra cipher hay PMF đã thương lượng. Protocol/AKM được ghi khi wpa_supplicant báo giá trị nhận diện rõ cho đúng BSSID. Captive portal giữ `unknown` nếu không nhận metadata phù hợp. Không xác minh cấu hình Router Admin, áp dụng mật khẩu cho dịch vụ hoặc gọi model thật. Khả năng chạy phép thử tùy thuộc route on-link và quyền bind socket trên hệ điều hành.

## Tự kiểm thử trên Ubuntu

1. Mở `cd ~/ATMKD` rồi `bash scripts/run_ubuntu.sh` từ desktop user. Nếu thiếu Gio, dùng gói `python3-gi` và `gir1.2-glib-2.0` theo [script setup](../scripts/setup_ubuntu.sh).
2. Giữ Internet trên card tích hợp và để USB ở Managed/disconnected. Chọn AP lab được phép trên **Wi-Fi Scanner**. Trước tiên chạy **Passive Assessment** và kiểm đủ sáu tệp.
3. Chọn **Connected Assessment** trên AP lab. Nhập mật khẩu hợp lệ khi cần hoặc dùng lab Open. Đối chiếu **Security Evidence**, trạng thái Connected và cấu hình USB trong Full Evidence. Kiểm tra USB quay lại disconnected và Internet vẫn qua card tích hợp.
4. Thử trường hợp mật khẩu không được chấp nhận hoặc hủy giữa chừng. Kiểm tra trạng thái, cleanup và vị trí hồ sơ. Chỉ chạy một phép thử TCP nếu biết trước đích, cổng dịch vụ thử và chính sách lab. Đối chiếu bản xuất đã giảm định danh trước khi bàn giao cho thành viên AI.

## Bổ sung phục hồi khi thiếu Beacon

Hai lần thất bại lúc 22:53 và 22:55 ở 2462 MHz đều ghi nhận helper đã bật monitor trên USB. Cả ba lần kiểm tra của từng phiên trả exit 0 từ dumpcap, 0 gói khớp, 0 quảng bá được giữ và RX delta 0. Helper xác nhận khôi phục sau cả hai phiên. Mã cũ kết thúc assessment trước khi thử kết nối. Kết quả này xác định điểm thất bại ở readiness. Nhật ký không đủ để phân biệt lỗi driver với nguyên nhân thu RF khác. Hồ sơ Passive trước đó của AP cùng tên ở kênh 11 có 520 frame. [Log của phiên đầu](../logs/secure_wave.log#L3571), [log của phiên sau](../logs/secure_wave.log#L3588).

Sau khi xác nhận khôi phục, lỗi readiness hoặc capture thiếu bằng chứng cho phép Connected tiếp tục qua kiểm tra USB Managed và đúng BSSID hiện có. Nếu cả hai nguồn đều thất bại, `failure.json` ghi cả hai nguyên nhân. Partial Assessment dùng context `1.4.0`, chỉ lưu năm JSON và có thể xuất hoặc replay theo hợp đồng hiện có. Hồ sơ có capture hợp lệ vẫn có sáu tệp. Tên thư mục mới mang dạng `SSID__AssessmentMode__YYYY-MM-DD_HH-mm-ss__ShortID`. History và Results đọc mode từ manifest hoặc từ Evidence hiện có của hồ sơ cũ.

Bộ hồi quy sau bản phục hồi đạt **393/393**. Đối chiếu đường dẫn và SHA-256 giữ nguyên **148 tệp** trong hai vị trí Assessment hiện có, gồm các lần thử thất bại trước đó. Chưa quét hoặc kết nối Wi-Fi thật trong đợt sửa này.
