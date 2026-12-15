# Báo cáo triển khai Advanced Passive Assessment

Mốc nền tảng là `main` tại `0e00d1a88b6e674cba0b83c8e6937b4b86a62f35`. Thay đổi nằm trong working tree của nhánh `feature/advanced-passive`.

## Kiến trúc trước và sau

Trước đây, **Start Assessment** kiểm tra bằng Beacon, sau đó thu Beacon của AP mục tiêu. TShark đọc capture, pipeline dựng Full Evidence, Compact Evidence, truy xuất Knowledge và lưu AI Input.

Level 2 vẫn bắt đầu tính giờ thu chính sau khi nhận Beacon của AP. Người dùng đặt thời lượng ngay trên **Wi-Fi Scanner**, mặc định 60 giây, giới hạn 1–300 giây. Dumpcap lọc theo BSSID, đầu gửi hoặc đầu nhận và loại frame. Bộ giảm dữ liệu nhận luồng packet qua pipe trong bộ nhớ, lọc lại và chỉ ghi bản chiếu metadata ra PCAPNG. Sau khi khôi phục USB, TShark đọc PCAPNG qua cùng pipeline hiện có. Bộ kết quả hiển thị ở **Assessment Results**. **Export Assessment** tiếp tục tạo gói chia sẻ giảm định danh, gồm Compact Evidence và Retrieved Knowledge, bỏ capture cục bộ.

Bước xác nhận Beacon, helper root-owned, phiên Polkit, kiểm tra tần số và khôi phục USB dùng giao thức hiện tại. Việc thu chính đổi đích dumpcap sang pipe để dữ liệu bị loại trước khi ghi. Card tích hợp nằm ngoài phiên monitor. Code mốc và các thay đổi tương ứng nằm trong [thu thập Live](../collector/live.py), [bộ giảm dữ liệu](../collector/passive_capture.py), [quy trình lưu](../application/wifi_evidence/workflow.py) và [dịch vụ Evidence](../application/wifi_evidence/service.py).

## Các frame và dữ kiện được hỗ trợ

| Frame | Dữ kiện được giữ | Phạm vi diễn giải |
| --- | --- | --- |
| Beacon, Probe Response | SSID/BSSID của AP trong hồ sơ riêng, RSN và RSNX, AKM, cipher, PMF, WPS đã lọc, các IE capability đã cho phép, kênh/tần số/RSSI nếu có | Cấu hình được quảng bá trong mẫu |
| Authentication | Thuật toán, sequence xác thực và status code nếu frame do AP gửi | Metadata xác thực quan sát được. Một phản hồi khác 0 được tổng hợp khi đủ căn cứ, ngoại trừ các mã điều khiển SAE đã biết |
| Association Request, Reassociation Request | Suite và PMF từ RSN/RSNX đã giải mã | Cấu hình được yêu cầu. Địa chỉ AP trước đó trong Reassociation bị xóa |
| Association Response, Reassociation Response | Status code và các trường RSN/RSNX nếu có | Trạng thái báo trong frame. Association ID bị xóa. Status 0 chưa đủ để kết luận kết nối hoàn tất |
| Deauthentication, Disassociation | Loại sự kiện và reason code nhìn thấy | Sự kiện ngắt kết nối được quan sát. Nguyên nhân thực tế và tác nhân chưa xác định |
| Action | Category SA Query 8 và action 0 hoặc 1 ở frame nhìn thấy được | Dấu hiệu metadata. Transaction ID bị bỏ và trạng thái PMF đã thương lượng giữ `unknown` |

Bộ giảm dữ liệu loại frame Protected, Data, EAPOL, Control, Action ngoài danh sách và frame ngoài phạm vi BSSID. Nó bỏ phần thân Authentication, PMKID, trường vendor tùy ý, định danh client, sequence 802.11 và các định danh giao dịch. Client unicast được thay bằng một địa chỉ dùng chung, không dùng để nhận diện hay nối các lần xuất hiện. Hồ sơ cục bộ vẫn có SSID và BSSID của AP phục vụ đối chiếu. Xem [bộ giảm dữ liệu](../collector/passive_capture.py) và [giải mã sự kiện](../collector/management.py).

## Full Evidence, Compact Evidence và AI Input

- **Full Evidence** giữ biến thể quảng bá, vai trò frame, các trường đã giải mã, trạng thái trường, refs có frame number và nguồn, cùng số liệu radio và giới hạn thu thập. Khóa `extensions.collection.capture_profile` ghi `advanced_passive`. SHA-256 mô tả tệp PCAPNG đã giảm dữ liệu.
- **Compact Evidence** nhóm cùng loại sự kiện và cùng giá trị metadata. `observations.connection_events` giữ role, subtype, count, features và Evidence IDs. `observations.advanced_passive` ghi số lượng theo vai trò, quan sát thất bại xác thực, disconnect và các so sánh khác biệt giữa yêu cầu và mọi mẫu quảng bá so sánh được. Mỗi khác biệt dẫn cả refs yêu cầu và refs quảng bá. Trạng thái kết nối hoặc bảo mật đã thương lượng giữ `unknown` khi thiếu dữ kiện. `false` đã giải mã được giữ nguyên. Dữ kiện thiếu có lý do như `not_observed`, `unsupported` hoặc `malformed` khi TShark có căn cứ phân biệt.
- **AI Input** giữ đúng hai đối số `evidence` và `knowledge` của provider. Context có rubric, nguồn, phạm vi và technical checks. Egress kiểm schema và trường dữ kiện cho phép. AI Input không có đường dẫn thư mục, SSID/BSSID, địa chỉ client, raw packet hoặc bí mật. Mức chất lượng Evidence tách riêng khỏi rủi ro và việc có sự kiện kết nối.
- **Manifest và schema**. Manifest ghi `capture_profile`, `analysis_contract_version` và `capture_limitations`. Full/Compact giữ phiên bản bao `1.0.0`. Context Level 2 là `1.2.0` và context Level 1 vẫn đọc ở `1.1.0`. AI Output giữ `1.1.0` và bổ sung category `management_event` cho quan sát có claim. Output Validator đối chiếu claim với đúng trường, giá trị, Evidence ID và Knowledge ID. Validator kiểm được các ràng buộc đã xác định. Lập luận tự do vẫn cần đánh giá riêng.
- **Lưu trữ**. Giữ thư mục `SSID__YYYY-MM-DD_HH-mm-ss__ShortID` và tùy chọn **Assessment Storage Location**. Một phiên mới hoàn tất gồm `capture.pcapng`, `full_evidence.json`, `compact_evidence.json`, `retrieved_knowledge.json`, `ai_input.json` và `manifest.json`. Khi chỉ thấy quảng bá hợp lệ, pipeline vẫn hoàn tất. Khi không có quảng bá mục tiêu hợp lệ, kết quả là lỗi thu thập và không tạo JSON bằng chứng giả.

Đối chiếu tại [dựng Full Evidence](../collector/pipeline.py), [Compact Evidence](../processing/compact_evidence.py), [nhóm sự kiện](../processing/management.py), [AI Input preflight](../ai_core/input.py), [egress](../ai_core/egress.py) và [Output Validator](../processing/validate_ai_output.py).

## Knowledge Base, RAG và rubric

Ba topic mới bao phủ quan sát Association/Reassociation, Disconnect và giới hạn đọc metadata quản lý. Retriever chọn topic theo trường đã giải mã và loại sự kiện. Mẫu Beacon-only vẫn nhận topic quảng bá và giới hạn thụ động; kiến thức kết nối không chiếm ngân sách khi thiếu sự kiện. Rules tiếp tục kiểm các điều kiện kỹ thuật. Rubric và System Prompt yêu cầu phân biệt quảng bá, yêu cầu, quan sát và thương lượng; không ép model lặp lại mức risk từ Rules. Xem [index](../knowledge_base/index.json), [retriever](../knowledge_base/retriever.py), [phương pháp đánh giá](SECURITY_ASSESSMENT_METHODOLOGY.md) và [System Prompt](../ai_core/prompt.py).

Nguồn IEEE xác định chuẩn nền và phiên bản 802.11-2024. IETF RFC 8110, mục 4.2–4.5, cung cấp ví dụ tách discovery, association và các bước sau association trong OWE. Tài liệu Wireshark đối chiếu được tên trường TShark và chế độ dumpcap. Các topic không gán số điều khoản IEEE khi chưa xác minh được. [IEEE 802.11-2024](https://standards.ieee.org/ieee/802.11/10548/), [RFC 8110, mục 4.3](https://www.rfc-editor.org/rfc/rfc8110.html#section-4.3), [Wireshark WLAN field reference](https://www.wireshark.org/docs/dfref/w/wlan.html), [Wireshark dumpcap manual](https://www.wireshark.org/docs/man-pages/dumpcap.html).

## Kiểm thử và bảo toàn dữ liệu

- **349 PASS**, gồm 339 regression tests và 10 test Level 2. Bộ test gồm luồng GUI với capture mô phỏng và bài kiểm capture thật chỉ đọc của bộ hồi quy.
- Fixture tổng hợp đi qua libpcap, dumpcap ngoại tuyến, giảm dữ liệu, TShark, xử lý Evidence, RAG, egress và Output Validator. Các bài kiểm bao phủ Beacon-only, Probe Response, Authentication, Association/Reassociation, Disconnect, Action, trao đổi không đủ, dữ kiện không tương thích, dữ kiện malformed/unsupported, tương thích Level 1 và nhập lại PCAPNG đã giảm dữ liệu.
- Test Start Assessment lưu đúng sáu file. AI Input khớp Compact Evidence và Retrieved Knowledge trên đĩa. Mock xác nhận quá trình thu mới không gọi cả provider đã đăng ký.
- Đối chiếu SHA-256 trước và sau khớp toàn bộ **74 tệp** trong **2 thư mục** Assessment đang được cấu hình hoặc thuộc diện tương thích. Chỉ đọc capture tham chiếu của bộ hồi quy, gồm phiên 223 Beacon. Dữ liệu thử mới nằm trong thư mục tạm.
- Chưa nghiệm thu RF, USB TP-Link, Polkit hoặc khôi phục adapter trên thiết bị thật. Không quét Wi-Fi thật, ghi dataset thật hoặc gọi API. Kết quả mock và validator không đo độ chính xác của model.

## Giới hạn kỹ thuật

- Capture cục bộ là PCAPNG đã giảm dữ liệu. Packet count mô tả các frame được giữ lại. Các IE không hợp lệ bị loại sớm có thể xuất hiện ở Evidence dưới dạng thiếu trường. Frame được đánh số lại trong tệp chiếu.
- Một BSSID trên một tần số và một khoảng thời gian chỉ cho lát cắt quan sát. Số lượng sự kiện có thể gồm retransmission. Tính năng không ghép các frame theo client hoặc phiên, vì vậy trạng thái bảo mật đã thương lượng giữ `unknown`.
- Bộ lọc bỏ cả Action được bảo vệ. Có thể không thấy SA Query trên mạng sử dụng PMF. Thiếu sự kiện chưa đủ để kết luận khả năng bị tắt hoặc hành vi không tồn tại.
- Hồ sơ chỉ hỗ trợ đánh giá cấu hình quảng bá và metadata quan sát được. Chất lượng chứng cứ và mức rủi ro có phạm vi riêng. Metadata radio và security fingerprint trong bản chia sẻ vẫn có khả năng liên kết.

## Kiểm thử thủ công trên Ubuntu

1. Trong phiên desktop của tài khoản thường, chạy `cd ~/ATMKD` rồi `bash scripts/run_ubuntu.sh`.
2. Giữ Internet trên card tích hợp và dùng đúng USB cho **Wi-Fi Scanner**. Chọn AP lab được phép đánh giá và thời lượng, rồi nhấn **Start Assessment**.
3. Sau khi có kết quả, mở **Security Evidence** để đối chiếu các sự kiện, hoặc xác nhận thông báo chưa quan sát sự kiện. Trong **Open Assessment Folder**, kiểm sáu file, profile trong manifest và so sánh `ai_input.json` với hai tệp Evidence/Knowledge tương ứng.
4. Xác nhận USB trở về trạng thái ban đầu và card tích hợp vẫn kết nối. Thử một phiên chỉ có Beacon và một phiên có hoạt động tự nhiên của AP lab. Dùng **Export Assessment** để chuyển bản giảm định danh cho thành viên AI.

## Bàn giao và danh sách tệp

Thành viên AI dùng [hướng dẫn tích hợp](AI_INTEGRATION_GUIDE.md) để đọc hồ sơ Level 1 hoặc Level 2. Provider giữ interface `analyze(evidence, knowledge)`. Lấy payload trực tiếp từ AI Input đã lưu khi được phép. Đối với bản export, ghép Compact Evidence và Retrieved Knowledge theo envelope trong hướng dẫn. Chỉ chạy **Analyze with AI** có chủ đích với đích đã được cho phép.

| Nhóm | Tệp đã sửa hoặc thêm |
| --- | --- |
| Collector | `collector/live.py`, `collector/passive_capture.py`, `collector/reader.py`, `collector/classification.py`, `collector/management.py`, `collector/pipeline.py`, `collector/scope.py` |
| Ứng dụng và GUI | `application/wifi_evidence/service.py`, `application/wifi_evidence/workflow.py`, `gui/pages/scanner.py`, `gui/pages/capture_evidence.py`, `gui/pages/results.py` |
| Evidence và AI | `processing/compact_evidence.py`, `processing/evidence_quality.py`, `processing/management.py`, `processing/validate_ai_output.py`, `ai_core/egress.py`, `ai_core/input.py`, `ai_core/prompt.py` |
| Hợp đồng | `contracts/ai_input.schema.json`, `contracts/ai_output.schema.json`, `contracts/compact_input.schema.json` |
| Knowledge | `knowledge_base/index.json`, `knowledge_base/retriever.py`, `knowledge_base/topics/advanced_management.md`, `knowledge_base/topics/association_observations.md`, `knowledge_base/topics/disconnect_observations.md` |
| Test | `tests/test_advanced_passive.py`, `tests/test_assessment_workflow.py`, `tests/test_linux_collector.py`, `tests/wifi_evidence/passive_packets.py` |
| Tài liệu | `docs/ADVANCED_PASSIVE_IMPLEMENTATION_REPORT.md`, `docs/AI_INTEGRATION_GUIDE.md`, `docs/LINUX_COLLECTOR_GUIDE.md`, `docs/SECURITY_ASSESSMENT_METHODOLOGY.md` |
