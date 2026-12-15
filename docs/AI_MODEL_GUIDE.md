# Chạy thử Qwen3-VL 2B trên Windows

Dùng nhánh `feature/qwen-provider` cho đến khi nhóm hợp nhất vào `main`. Chạy PowerShell tại thư mục chứa `app.py`, `ai_core` và `contracts`. Chỉ dùng dữ liệu mẫu hoặc dữ liệu bạn có quyền đánh giá.

## Chuẩn bị một lần

Cài Python có Tkinter (máy thử dùng 3.13.6), Ollama và Wireshark kèm TShark. Mở Ollama. Nếu chưa có môi trường Python của dự án, chạy các lệnh sau.

~~~powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
ollama list
~~~

Chỉ chạy `ollama pull qwen3-vl:2b` khi danh sách chưa có đúng tag đó. Kiểm tra bằng `ollama show qwen3-vl:2b`. Ollama quản lý đường dẫn và cache model trên máy. Không chép weights hoặc thông tin đăng nhập vào repo. Nếu chưa có dịch vụ, chạy `ollama serve` ở cửa sổ khác. Khi ứng dụng Ollama đã phục vụ ở cổng 11434 thì bỏ qua bước này.

## Demo trong ứng dụng

~~~powershell
if (-not (Test-Path -LiteralPath demo.pcapng)) { .\.venv\Scripts\python.exe -m scripts.create_demo_capture }
.\.venv\Scripts\python.exe app.py
~~~

1. Chọn **Capture Evidence → Import PCAP / PCAPNG** rồi mở `demo.pcapng`. Đây là file giả lập một beacon, tạo hoàn toàn ngoại tuyến.
2. Chọn **TestAP**. Khi hiện **Evidence ready**, xem **Compact AI JSON** và **Retrieved Knowledge**. Nếu TShark nằm ngoài PATH và thư mục cài mặc định, đặt `$env:TSHARK_PATH` thành đường dẫn đầy đủ tới `tshark.exe` trước khi mở ứng dụng.
3. Giữ **Retrieve Knowledge** và bấm **Run AI Analysis**. Tab **AI Analysis** hiển thị model, trạng thái, nhận định và tham chiếu. **Cancel AI** dừng yêu cầu mà vẫn giữ bằng chứng.
4. Đối chiếu với dữ liệu gốc của TestAP. AKM là SAE, group và pairwise cipher là CCMP-128, hai cờ PMF đều true. WPS chưa biết. Nếu phần giải thích nói thiếu cipher hay thiếu PMF, hãy ghi nhận là lỗi nội dung của model.
5. Lưu nhận xét trước khi bỏ chọn **Retrieve Knowledge** vì thao tác này xóa báo cáo cũ. Chạy lại trên cùng AP để so sánh.

## Test riêng bằng JSON

Hai lệnh sau dùng dữ liệu giả lập có sẵn, không cần TShark. Kết quả JSON ghi ra stdout, số liệu hiệu năng ghi ra stderr.

~~~powershell
.\.venv\Scripts\python.exe -m scripts.check_provider examples/compact/wpa3_personal.json --metrics
.\.venv\Scripts\python.exe -m scripts.check_provider examples/compact/wpa3_personal.json --metrics --no-knowledge
~~~

`completed` cho biết đã nhận kết quả hợp lệ về cấu trúc và tham chiếu. `INSUFFICIENT_EVIDENCE` là một mức đánh giá hợp lệ. Luôn đối chiếu nhận định với Compact trước khi làm theo khuyến nghị.

## Cấu hình đã chạy

| Thành phần | Giá trị |
|---|---|
| Model cục bộ | `qwen3-vl:2b`, ID rút gọn `0635d9d857d4`, kiến trúc qwen3vl, 2.1B, Q4_K_M |
| Runtime | Ollama 0.40.22, runner llamacpp, HTTP loopback `127.0.0.1:11434/api/generate` |
| Cửa sổ | Ollama báo model hỗ trợ 262.144 token. Provider yêu cầu 8.192 token, đầu ra tối đa 1.024 token. |
| Sinh văn bản | temperature 0, seed 42, repeat penalty 1.12, think false, keep_alive 10 phút |
| Đầu vào | Một yêu cầu văn bản cho mỗi lần đánh giá. Không dùng ảnh hay mô hình phụ. |

## Khi có lỗi

| Mã | Cách kiểm tra |
|---|---|
| AI_NOT_CONFIGURED | Đặt `$env:SWA_AI_PROVIDER = 'qwen'` rồi khởi động lại. Giá trị `none` tắt đăng ký tự động. |
| MODEL_UNAVAILABLE | Kiểm tra `ollama list`, đúng tag, cổng dịch vụ, thư viện Python và bộ nhớ còn trống. |
| TIMEOUT | Hạn mặc định là 120 giây. Kiểm tra `ollama ps` và tải máy rồi thử lại trên mẫu nhỏ. |
| INVALID_OUTPUT | Kiểm tra input, mã tham chiếu, JSON và giới hạn ngữ cảnh. Provider không tự thử lại hay điền kết luận thay model. |
| CANCELLED | Chọn **Run AI Analysis** khi muốn chạy lại. |

Xem [cách tích hợp](AI_INTEGRATION_GUIDE.md) và [báo cáo thực nghiệm](AI_EVALUATION_REPORT.md) để tái hiện phép đo.
