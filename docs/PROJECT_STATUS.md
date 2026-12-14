# Trạng thái dự án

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
