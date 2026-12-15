# Secure Wave Analyzer AI

Ứng dụng desktop Tkinter để quét Wi-Fi trên Windows, giữ luồng Security Rules hiện tại và phân tích bằng chứng thụ động từ PCAP/PCAPNG. Capture Evidence được tích hợp trong cùng ứng dụng. Ứng dụng tạo Full Evidence 1.0.0, Compact Evidence và Knowledge Context để chuyển cho AI Analyzer.

Trang **Capture Evidence** dùng Qwen3-VL 2B qua Ollama cục bộ. Xem [cách cài đặt và demo TestAP](docs/AI_MODEL_GUIDE.md) và [kết quả thực nghiệm](docs/AI_EVALUATION_REPORT.md). Model được nạp khi phân tích lần đầu. Hãy đối chiếu nhận định kỹ thuật với bằng chứng dù kết quả đã qua kiểm tra JSON và ID.

## Chạy ứng dụng

~~~powershell
git clone -b feature/qwen-provider git@github.com:Sugar062/ATMKD.git
cd ATMKD
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
~~~

Nếu đã clone, lưu thay đổi cục bộ, chạy `git fetch origin`, `git switch feature/qwen-provider` rồi `git pull --ff-only origin feature/qwen-provider`. Python 3.13 có Tk cũng đã chạy được. Nếu PowerShell chặn kích hoạt, sau khi tạo môi trường chạy trực tiếp

~~~powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
~~~

Nhập capture cần Wireshark/TShark. TShark chỉ xuất các trường metadata trong allowlist, không xuất packet payload. Chỉ xử lý capture hoặc mạng người dùng được phép đánh giá.

## Luồng Capture Evidence

Mở Ollama với model `qwen3-vl:2b` đã cài. Để thử ngoại tuyến, tạo mẫu bằng `.\.venv\Scripts\python.exe -m scripts.create_demo_capture` rồi chọn **Capture Evidence → Import PCAP / PCAPNG → demo.pcapng → TestAP → Run AI Analysis**. Đọc kết quả tại **AI Analysis**. Có thể bỏ chọn **Retrieve Knowledge** để chạy lần nữa trên cùng dữ liệu.

Mở trang Capture Evidence, nhập PCAP/PCAPNG, chọn AP rồi xem Evidence Review, Compact AI JSON và Knowledge được truy xuất. Có thể xuất Full Evidence đã ẩn danh. Compact Evidence không gửi SSID/BSSID, hash capture hoặc số thứ tự từng frame. Nó vẫn giữ biến thể, trạng thái chưa biết, xung đột, mốc thời gian tương đối và Evidence ID. Dữ liệu AP quảng bá không xác nhận cơ chế mà client đã thương lượng.

Wi-Fi Scanner, Security Assessment, History và Reports hiện tại vẫn trong ứng dụng. Kết luận Rules tách biệt với đánh giá AI.

## Tích hợp AI

Bắt đầu từ [Hướng dẫn tích hợp AI](docs/AI_INTEGRATION_GUIDE.md). Contract, kiến trúc và Knowledge được giải thích trong [AI Input](docs/AI_INPUT_CONTRACT.md), [AI Output](docs/AI_OUTPUT_CONTRACT.md), [Architecture](docs/ARCHITECTURE.md) và [Knowledge Base](docs/KNOWLEDGE_BASE_GUIDE.md).

## Ghi công

Phát triển từ [Secure Wave Analyzer](https://github.com/Stipenlufi/Secure-Wave-Analyzer) của Secure Wave Analyzer Contributors theo [MIT](LICENSE).

## Kiểm thử

~~~powershell
python -m pytest -q
~~~

Regression capture tùy chọn dùng COLLECTOR_TEST_CAPTURE với file ngoài repository. Xem [Test Report](docs/TEST_REPORT.md) và [Project Status](docs/PROJECT_STATUS.md).
