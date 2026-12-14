# Kiến trúc Secure Wave Analyzer AI

Ứng dụng giữ GUI Tkinter, scanner, Security Rules, API edition, SQLite, lịch sử và báo cáo hiện có. Capture Evidence là một trang mới trong ứng dụng chung.

~~~text
Wi-Fi Scanner hiện có            Import PCAP/PCAPNG
          |                              |
          v                              v
Ứng dụng hiện tại              TShark allowlisted reader
                                         |
                              Chuẩn hóa và tổng hợp
                                         |
                      Full Evidence 1.0.0 và Evidence ID
                                         |
                         Compact Evidence và Knowledge
                                         |
                           AIAnalyzer/provider của nhóm
                                         |
                         Schema và ID validation
                                         |
                        Capture Evidence trong Tkinter
~~~

collector/ đọc các trường metadata được allowlist và dùng TShark. processing/ tạo compact projection và kiểm tra output. knowledge_base/ cung cấp topic retrieval Python thuần. ai_core/ định nghĩa analyzer contract và trạng thái chưa cấu hình. application/wifi_evidence/ điều phối pipeline. GUI gọi application service, không gọi shell trực tiếp. Scanner Windows hiện có tiếp tục dùng Native Wi-Fi API và Netsh.

Full Evidence giữ dữ liệu parser, tham chiếu nguồn và frame để kiểm chứng cục bộ. Compact Evidence bỏ SSID, BSSID, hash capture và chỉ số từng frame, đồng thời giữ mọi biến thể, trạng thái unknown, xung đột, số quan sát, thời gian tương đối và Evidence ID. Retrieval chỉ chọn kiến thức phù hợp theo tags. Kết luận Rules cũ không được đưa vào đầu vào AI.

Capture Evidence nhập file offline trên Windows và xuất Full Evidence ẩn danh. Raw capture không nằm trong repository. Linux Live Capture và đánh giá cấu hình quản trị chưa được tích hợp vào trang mới.
