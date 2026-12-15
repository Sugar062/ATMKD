# Secure Wave Analyzer AI

## Ubuntu Linux native — Collector branch

Nền tảng triển khai chính: **Ubuntu 24.04 LTS máy thật**. Branch `feature/linux-collector` bổ sung nhận diện USB Wi-Fi, scanner NetworkManager, chọn AP, monitor lease có khôi phục adapter, live capture Beacon thụ động và export assessment bundle. Import PCAP/PCAPNG và pipeline Full Evidence → Compact JSON → Knowledge Retrieval được dùng chung. Không cần model AI để sử dụng Collector.

```bash
git clone --branch feature/linux-collector https://github.com/Sugar062/ATMKD.git
cd ATMKD
bash scripts/setup_ubuntu.sh
bash scripts/run_ubuntu.sh
```

GUI chạy bằng user thường; quyền dumpcap được cấu hình một lần, đổi mode/kênh USB qua helper root-owned có Polkit authorization. Không tự đổi card tích hợp, cài driver/kernel, Ollama hoặc model. Live chỉ Beacon mục tiêu, tối đa 300 giây; không payload/client authentication/injection/deauth.

**Chưa nghiệm thu live hardware Ubuntu**: test mock và regression capture không thay thế kiểm thử driver/card thật. Chưa merge main hoặc branch `feature/qwen-provider`.

- [Ubuntu Setup](docs/UBUNTU_SETUP.md)
- [Hardware Acceptance Test](docs/UBUNTU_HARDWARE_TEST.md)
- [Linux Collector Guide](docs/LINUX_COLLECTOR_GUIDE.md)
- [Security Assessment Methodology](docs/SECURITY_ASSESSMENT_METHODOLOGY.md)
- [Linux Compatibility Audit](docs/LINUX_COMPATIBILITY_AUDIT.md)
- [Test Report](docs/TEST_REPORT.md) / [Project Status](docs/PROJECT_STATUS.md)

Các hướng dẫn Windows bên dưới được giữ để tương thích phiên bản trước; Ubuntu là hướng phát triển chính của Collector hiện tại.

Ứng dụng desktop Tkinter để quét Wi-Fi trên Windows, giữ luồng Security Rules hiện tại và phân tích bằng chứng thụ động từ PCAP/PCAPNG. Capture Evidence được tích hợp trong cùng ứng dụng. Ứng dụng tạo Full Evidence 1.0.0, Compact Evidence và Knowledge Context để chuyển cho AI Analyzer.

Chưa có model AI trong repository. Khi chưa cấu hình provider, Dashboard và trang Capture Evidence hiển thị AI Model Not Configured, không tạo kết quả giả.

## Chạy ứng dụng

~~~powershell
git clone -b main git@github.com:Sugar062/ATMKD.git
cd ATMKD
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
~~~

Nếu đã clone, dùng `git switch main` và `git pull --ff-only origin main`. Nếu launcher không nhận Python 3.12, thay `py -3.12` bằng đường dẫn interpreter 3.12 có Tk. Nếu PowerShell chặn kích hoạt, sau khi tạo môi trường chạy trực tiếp

~~~powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
~~~

Nhập capture cần Wireshark/TShark. TShark chỉ xuất các trường metadata trong allowlist, không xuất packet payload. Chỉ xử lý capture hoặc mạng người dùng được phép đánh giá.

## Luồng Capture Evidence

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
