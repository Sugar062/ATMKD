# Báo cáo kiểm thử

## Kết quả tích hợp Qwen

Xem [báo cáo Qwen](AI_EVALUATION_REPORT.md) về 249 bài đạt, 2 bài bỏ qua, luồng GUI với model thật và đối chiếu 11 cặp mẫu. Phần dưới lưu lại kết quả tại thời điểm bàn giao Collector.

## Kết quả trên bản bàn giao Collector

- **PASS** Secure Wave Analyzer và các test bổ sung, 232 passed, 0 failed. Python 3.12, TShark trên Windows.
- **PASS** Capture tham chiếu có 2.825 frame, Management 2.472, Control 257, Data 96. Số lượng subtype Beacon 2.210, Probe Response 253, Probe Request 9, ACK 253, RTS 4, Data 78, Null Data 10, QoS Null 8. Phát hiện 13 AP.
- **PASS** Full Evidence và bản ẩn danh khớp schema cho cả 13 AP. Compact schema, retrieval và AI_NOT_CONFIGURED cũng được xác thực cho từng AP.
- **PASS** Regression AP được tìm theo đặc trưng, không hardcode trong pipeline. AP có 464 frame, 345 Beacon, 36 Probe Response, 75 Protected, 28 Retry, CCMP-128, AKM PSK/FT-PSK, MFPC=false, MFPR=false, WPS advertisement=true. Không quan sát Authentication/Association.
- **PASS** Hash capture gốc không thay đổi sau xử lý.
- **PASS** Bộ ví dụ compact synthetic khớp schema. Output contract, assessment ID và Evidence ID/Knowledge ID được kiểm tra. ID không tồn tại bị từ chối.
- **PASS** Tkinter test điều hướng qua trang Capture Evidence.

## Kích thước Compact

Trên 13 AP, kích thước Compact JSON trung vị là 3.816 byte. Ước lượng theo ký tự chia 4 là 954 token. Full JSON giảm 53,69% đến 81,10% tùy AP. Chưa có tokenizer Qwen nên token count chỉ là ước lượng.

## Chưa kiểm thử

- **NOT TESTED** Linux Live Capture/monitor mode và phần cứng Ubuntu từ phiên Windows. Import capture offline đã được xác minh.
- **NOT TESTED** Inference bằng model thật ở thời điểm bàn giao Collector. Nhánh Qwen đã bổ sung kiểm thử này.

## Phạm vi xác minh

Đã chạy regression tích hợp thay cho bộ độc lập. Smoke test Tkinter mở Dashboard và Capture Evidence, nhập PCAPNG, chọn AP, xem Compact và Knowledge, chạy khi thiếu provider và mock timeout trên worker, xuất và validate JSON ẩn danh. Đường dẫn hộp thoại được tự động cung cấp. Chưa thử riêng file PCAP cổ điển.

Knowledge UTF-8 nén khoảng trắng trên 13 AP có trung vị 5.906 byte, tính riêng với Compact. Ước lượng 954 token chưa gồm Knowledge hay prompt.
