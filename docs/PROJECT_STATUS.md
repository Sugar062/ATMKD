# Trạng thái dự án

## Tích hợp Qwen trên feature/qwen-provider

Từ bản Collector `aca4539`, nhánh này đã đăng ký Qwen3-VL 2B qua Ollama, tích hợp báo cáo và nút hủy trên Capture Evidence, hỗ trợ CLI và benchmark ghép cặp. Kiểm thử có Ollama và TShark đạt 249 bài, bỏ qua 2 bài cần file capture tham chiếu ngoài repo. Luồng TestAP chạy với model thật.

Toàn bộ 22 phản hồi thử nghiệm đạt kiểm tra JSON và tham chiếu. Tóm tắt có thể thiếu hoặc đọc ngược PMF. Cần đối chiếu từng kết luận với Compact. Xem [hướng dẫn demo](AI_MODEL_GUIDE.md) và [báo cáo](AI_EVALUATION_REPORT.md).

## Kết quả bàn giao Collector trên main

Bản bàn giao trên main tích hợp Offline Wi-Fi Evidence Collector vào ứng dụng Secure Wave Analyzer. Checkpoint nền tảng là commit 79cabbe trên main.

- 232 tests đạt khi bật regression capture.
- Regression capture có 2.825 frame và 13 AP.
- Full/Compact schema, ẩn danh, synthetic examples, retrieval, output/reference validation và AI_NOT_CONFIGURED đều được kiểm tra.
- Capture gốc không đổi và không thuộc repository.
- Compact Evidence trung vị 3.816 byte trên 13 AP. Con số 954 token là ước lượng cũ, chưa đo lại bằng tokenizer trên dữ liệu này.

## Phần đã tích hợp

Trang Tkinter Capture Evidence nhập PCAP/PCAPNG, liệt kê AP, tạo Full Evidence và Compact AI JSON, truy xuất Knowledge, báo trạng thái AI và xuất Full Evidence ẩn danh. Scanner Windows, Security Rules, AI edition, SQLite, History và Reports hiện tại được giữ lại. Rules không đưa kết luận vào Compact Evidence.

## Giới hạn

Linux Live Capture, kiểm tra phần cứng Ubuntu và Administrator Assessment chưa được tích hợp vào trang mới. Capture thực nghiệm tiếp tục nằm ngoài repository.

Hướng dẫn bàn giao chính là docs/AI_INTEGRATION_GUIDE.md. Dùng feature/qwen-provider cho phần tích hợp model.
