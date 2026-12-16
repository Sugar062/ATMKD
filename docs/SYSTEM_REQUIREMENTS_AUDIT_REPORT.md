# Audit yêu cầu hệ thống Secure Wave Analyzer

Ngày 2026-12-16. Mốc đối chiếu Collector là b5640005b171ba09c984e04b2104d328d214b7c0. Tham chiếu README, kế hoạch Phase 0–9, tài liệu kiến trúc, hợp đồng AI, Knowledge Base, báo cáo Scan, Recovery và Multi-Channel.

## 1. Tóm tắt điều hành

Collector Linux, Import Capture, Evidence và AI Input đủ điều kiện tích hợp ngoại tuyến. Model thật và chất lượng đánh giá đầu cuối cần nghiệm thu riêng. Collector có thể dùng thử với USB đã kiểm chứng. Độ ổn định USB dài hạn **NOT VERIFIED**. Kiểm thử phần mềm đạt 510 passed, 3 skipped, 0 failed.

## 2. Kiến trúc thực tế

Python và Tkinter dùng GUI tiếng Anh. Live/Import → TShark metadata → WifiEvidenceService → Full Evidence → Compact Evidence và Technical Rules → Knowledge Retrieval → AI Input → AIAnalyzer → AI Output Validator → Assessment Results. Collector và rules tạo dữ kiện kỹ thuật. Model đánh giá rủi ro và đưa khuyến nghị trong luồng Capture Evidence. Luồng cấu hình legacy vẫn có rules riêng.

## 3. Ma trận truy vết

| Yêu cầu | Trạng thái | Implementation và kiểm chứng |
|---|---|---|
| Scan 2.4 GHz và chọn AP theo BSSID | PASS | collector/linux.py, gui/pages/scanner.py và test target/frequency |
| Passive, RX readiness, đúng target và cleanup | PASS | collector/live.py, collector/passive_capture.py, helper và hồi quy capture |
| Connected được cấp phép, xác minh và cleanup | PASS | collector/connected*.py, test Connected và kết quả RF nhiều kênh |
| Giới hạn Level 1/2 và khóa USB | PASS | collector/usb_session.py, scripts/linux_monitor_helper.py |
| Complete/Partial và publish nguyên tử | PASS | application/wifi_evidence/workflow.py, schema, inventory và hash PCAP |
| Kết quả model | PARTIAL | Provider và validator hiện hữu, inference live chưa chạy trong audit |
| Router Administrator Mode | NOT IMPLEMENTED | Chưa có Playwright read-only, multimodal, review hoặc pipeline |
| USB ổn định dài hạn | NOT VERIFIED | Còn RX 0 ngắt quãng |
| Level 3, 5/6 GHz, Batch | OUT OF SCOPE | Giới hạn phạm vi audit |

## 4. Scanner

Managed Scan dùng NetworkManager và capability hiện hành. Hai AP trùng SSID vẫn được phân biệt bằng BSSID. Hint scan có tuổi ngắn và gắn USB/BSSID. Scan khi RX degraded chỉ cảnh báo. Managed Scan không xác minh Monitor RX và không gọi Polkit. Hồi quy gồm hint cũ, AP đổi kênh hoặc thiếu trong scan, và kênh bị vô hiệu hóa.

## 5. Passive và Connected

Passive yêu cầu Beacon đúng BSSID/frequency rồi giữ metadata management trong allowlist. Passive hoạt động không cần mật khẩu hoặc association. Connected dùng profile volatile gắn client, interface và BSSID. Mật khẩu đi qua pipe và profile tạm trong bộ nhớ. Worker xác minh BSSID, thu DHCP/DNS/IP/routing cục bộ, xác minh dọn profile và dùng guard với route/DNS. Cipher và PMF negotiated giữ unknown khi thiếu nguồn xác minh. TCP checks giới hạn ở endpoint người dùng đã cho phép.

## 6. Recovery và channel handling

Managed-first → khóa USB → xác nhận adapter/target → Monitor tại frequency hiện hành → RX readiness → tối đa hai lần phục hồi → main capture trong Monitor lease thành công → cleanup. RX tăng nhưng thiếu Beacon mục tiêu dừng đường recovery. Kiểm tra health có thể dùng Beacon chung. GUI không có nút Recover Adapter riêng. Level 2 chỉ tái tạo VIF trên PHY độc quyền của USB 2357:010c với rtl8xxxu sau Level 1. Audit bổ sung xác minh phạm vi USB/driver trực tiếp ở helper root và bốn ca hồi quy.

Kết quả trước audit ghi nhận Beacon ở 13/13 frequency được phép, chuỗi Connected 8 → Passive 11 → Passive 1 và GUI → Polkit → helper. Người dùng bổ sung Connected 8/1 với 259/477 frame và Passive 4/7/5 với 336/375/177 frame. Có phiên RX 0, phiên RX +85 thiếu Beacon mục tiêu và AP biến mất khỏi scan.

## 7. Evidence và Output Quality

Complete Live có capture.pcapng, Full, Compact, Knowledge, AI Input và manifest. Gate đọc lại capture và đối chiếu target, kênh/tần số, metadata, refs, provenance và SHA-256. Inventory và JSON được đọc lại từ staging trước khi publish. Connected Complete cần cả Passive hợp lệ và Connected verified. Partial cần sự đồng ý, kết nối đúng BSSID đã xác minh, scope connected_only, năm JSON và metadata capture trống. Import giữ PCAP/PCAPNG gốc và kiểm SHA-256 sau sao chép. SHA-256 được lưu cho capture. JSON được kiểm nội dung và schema, manifest không chứa hash riêng cho từng JSON.

## 8. Knowledge Base và RAG

knowledge_base/retriever.py dùng feature/profile, topic bắt buộc, thứ tự xác định và ngân sách UTF-8. Topic Connected phụ thuộc quan sát. Validator kiểm Knowledge ID, Evidence ID, loại claim, quan hệ với dữ kiện và giới hạn có thể kiểm bằng code. OpenAI-compatible adapter so Knowledge với KB hiện hành khi replay.

## 9. Khả năng tích hợp AI

AIAnalyzer.analyze(evidence, knowledge) và OpenAI-compatible hỗ trợ model ID trong cấu hình phiên. Evidence và AI Input vẫn lưu khi chưa cấu hình. Structured Output 1.1.0 chứa risk, recommendations, evidence limits và abstention. Grounding tự động có giới hạn với lập luận ngôn ngữ tự nhiên. Qwen PR #1 dùng qwen3-vl:2b với cùng interface và validator đầu ra. Tương thích đầu cuối cho Connected/Partial **NOT VERIFIED**. Merge thử bằng cây Git phát hiện conflict ở trang Capture Evidence và ba tài liệu. PR Qwen nằm ngoài phạm vi merge.

## 10. GUI, History, Import và Export

Đã đối chiếu Dashboard, Scanner, Import & Capture, Results, History, Settings, Export, Copy/View AI Input và Cancel. Test bao phủ import, lưu, export và History replay. History ghi kết quả replay vào sidecar riêng. Hàm CLI analyze_saved có thể ghi thêm output và cập nhật manifest trong thư mục truyền vào. Bash launcher/setup qua kiểm cú pháp. Audit chưa chạy lại GUI với RF.

## 11. Regression đã xác nhận

So với b564000, lỗi target verification dựa vào một scan và lỗi recovery/frequency trong các bản trung gian đã được xử lý trong working tree và bao phủ bằng test. Qua diff không thấy giới hạn AP/kênh cố định hoặc thay đổi AI schema sau checkpoint. Audit sửa thiếu guard ở helper root có thể nhận yêu cầu Level 2 ngoài phạm vi validated. Fixture mang tên interface suy ra MAC thật được đổi sang dữ liệu synthetic.

## 12. Phần chưa triển khai

Router Administrator Mode **NOT IMPLEMENTED**. Manual survey legacy vẫn là luồng riêng. Level 3, Monitor-first và Batch nằm ngoài phạm vi.

## 13. Giới hạn hiện tại

RX ngắt quãng, AP mất khỏi cache, thiếu Beacon mục tiêu và một số thuộc tính negotiated chưa xác định. Helper root-owned trên máy khác source sau guard. Môi trường thử tiếp cần triển khai helper đi cùng source qua setup Ubuntu. Card tích hợp, route và DNS khớp snapshot sau khi bỏ bộ đếm tuổi địa chỉ. Audit không chạy lại hardware matrix.

## 14. Regression và kiểm tra môi trường

Baseline 506 passed, 3 skipped. Sau guard đạt 510 passed, 3 skipped, 0 failed. Pip check và Bash syntax đạt. Cây source không có GitHub Actions workflow. GitHub API trả về danh sách branch rules trống ở thời điểm kiểm tra. Các skip cần capture bên ngoài repo.

## 15. Assessment đã kiểm tra

| Nguồn | Complete Passive | Complete Connected | Valid Partial | Failed | Cancelled | Thiếu manifest |
|---|---:|---:|---:|---:|---:|---:|
| Kho mặc định | 13 | 8 | 1 | 15 | 2 | 0 |
| Kho legacy chính | 11 | 0 | 0 | 0 | 0 | 2 |
| Hai kho thử nghiệm | 17 | 14 | 3 | 5 | 0 | 0 |
| Bốn bản sao legacy | 44 | 0 | 0 | 0 | 0 | 8 |
| Tổng thư mục kiểm tra | 85 | 22 | 4 | 20 | 2 | 10 |

11 ID legacy xuất hiện ở năm vị trí với AI Input đồng nhất theo SHA-256. Sau gộp bản sao có 63 Complete và 4 Partial theo ID. Mười thư mục Invalid theo inventory chỉ có PCAPNG và thiếu manifest. Chi tiết để cục bộ. Full/Compact 1.0.0, context 1.1.0/1.2.0/1.3.0/1.4.0 có 11/30/22/4 hồ sơ theo ID. AI Input 13.776–55.423 byte và 4–17 Knowledge items với scope advertisement_only, management_metadata và connected_only. Các bundle hợp lệ qua validator, kiểm capture thực và kiểm mẫu bí mật/định danh trong AI Input. Radio metadata, timing và ID còn khả năng liên kết. Full, manifest và PCAP giữ metadata cục bộ. 695 tệp tại tám kho giữ nguyên SHA-256. Thùng rác nằm ngoài tập bàn giao.

## 16. Bàn giao AI

Đọc ai_input.json với 67 hồ sơ hợp lệ theo ID. Chia sẻ trong phạm vi được cấp quyền. Tham chiếu docs/AI_INTEGRATION_GUIDE.md, contracts/analyzer_input.schema.json, contracts/compact_input.schema.json, contracts/ai_output.schema.json và ai_core/interface.py. Chạy validate_ai_input(payload, require_context=True), gọi provider với **payload rồi validate_ai_output(result, **payload). Chạy .venv/bin/python -m pytest -q tests/test_unified_security_pipeline.py tests/test_connected_partial.py để kiểm tương thích offline. Với 1.4.0 chỉ nhận định Connected đã xác minh và để trống suy luận từ quảng bá/management frames. Dữ liệu dùng cho inference, integration và evaluation. Ground truth cần được thu riêng nếu dùng để huấn luyện hoặc chấm chuẩn.

## 17. Merge readiness

AI Integration **READY** ở mức hợp đồng và dữ liệu ngoại tuyến. Bản thử nghiệm Collector **PARTIAL** vì RX ngắt quãng. Hardware long-term **NOT VERIFIED**. Checkpoint b564000 trên remote đã chứa định danh Wi-Fi và thiết bị. Chỉ đưa cây đã làm sạch vào main bằng squash để checkpoint này không trở thành tổ tiên của main. Bản gốc và diagnostics giữ cục bộ. Việc xử lý dữ liệu trong lịch sử remote cần quyết định riêng từ chủ repo. Trạng thái push/merge xác minh bằng ref GitHub.
