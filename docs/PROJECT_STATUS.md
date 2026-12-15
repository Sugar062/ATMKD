# Trạng thái dự án

## Linux Collector — 2026-12-15

Branch đang phát triển: `feature/linux-collector`, dựa trên `origin/main` tại `aca45397134f9dce6ecbde95f98e75fa5d7c8a30`. Origin được xác nhận là Sugar062/ATMKD. Không merge/sửa branch AI `feature/qwen-provider`, không merge main trước hardware acceptance.

Đã thêm Linux adapter discovery (iw/sysfs), NetworkManager scanner, chọn AP/USB, root-owned monitor lease có snapshot/restore, dumpcap Beacon-only capture có giới hạn/stop/cancel/progress, shared import pipeline, evidence completeness và export bundle ẩn danh. Dashboard cập nhật OS/adapters/TShark/capture/AI. Schema và interface AI giữ 1.0.0; không cài runtime/model hoặc inference.

Phạm vi thay đổi: `collector/linux.py`, `collector/live.py`, helper/scripts Ubuntu; reader link-layer verification; `processing/evidence_quality.py`; service export/quality; các trang scanner/capture/dashboard, close lifecycle; platform dispatch/guards ở src; tests parser/process/GUI; tài liệu setup/hardware/methodology/audit. Knowledge Base, extractor/security feature logic, database/history và provider AI không được viết lại.

Live chỉ thu Beacon để không lưu traffic/client authentication. Vì vậy Probe Response/control/data/auth/assoc chỉ có thể được xử lý qua capture import có sẵn; không tạo giả các event đó trong live. `assessment_mode=import_capture` vẫn đúng với parser PCAPNG chung; nguồn live lưu trong Full extensions và manifest.

### Điều kiện còn lại trước bàn giao/merge AI

1. Chạy [17 hardware acceptance tests](UBUNTU_HARDWARE_TEST.md) trên Ubuntu thật; đặc biệt RTL8188EUS/radiotap/filter, quyền Polkit/dumpcap, Internet internal, stop/cancel/close/unplug/restoration.
2. Ghi version/commit và PASS/FAIL/BLOCKED; không coi mock là chứng nhận driver.
3. Thử bundle đã ẩn danh với provider của thành viên AI, giữ schema và validate output/references; không đưa raw capture vào model.
4. Review/test integration riêng trước khi đề xuất merge; chưa có inference thật trong branch này.

Xem [Test Report](TEST_REPORT.md) cho kết quả phần mềm mới nhất. Các mục bên dưới là lịch sử bàn giao offline Collector.

Automated verification mới nhất: **276 passed**, gồm regression capture thật và mock Linux/GUI; không có hardware Ubuntu PASS. Commit nguồn sẽ được push riêng lên `feature/linux-collector`, không merge main. Hash local/remote được xác nhận trong báo cáo bàn giao, tránh nhúng self-referential commit hash trong tài liệu của chính commit.

## Kết quả hiện tại

Bản bàn giao trên main tích hợp Offline Wi-Fi Evidence Collector vào ứng dụng Secure Wave Analyzer. Checkpoint nền tảng là commit 79cabbe trên main.

- 232 tests đạt khi bật regression capture.
- Regression capture có 2.825 frame và 13 AP.
- Full/Compact schema, ẩn danh, synthetic examples, retrieval, output/reference validation và AI_NOT_CONFIGURED đều được kiểm tra.
- Capture gốc không đổi và không thuộc repository.
- Compact Evidence trung vị 3.816 byte, ước lượng thô 954 token. Chưa có tokenizer Qwen.

## Phần đã tích hợp

Trang Tkinter Capture Evidence nhập PCAP/PCAPNG, liệt kê AP, tạo Full Evidence và Compact AI JSON, truy xuất Knowledge, báo trạng thái AI và xuất Full Evidence ẩn danh. Scanner Windows, Security Rules, AI edition, SQLite, History và Reports hiện tại được giữ lại. Rules không đưa kết luận vào Compact Evidence.

## Giới hạn

Chưa có provider/model thật. Linux Live Capture, kiểm tra phần cứng Ubuntu và Administrator Assessment chưa được tích hợp vào trang mới. Capture thực nghiệm tiếp tục nằm ngoài repository.

Hướng dẫn bàn giao chính là docs/AI_INTEGRATION_GUIDE.md. Dùng feature/qwen-provider cho phần tích hợp model.
