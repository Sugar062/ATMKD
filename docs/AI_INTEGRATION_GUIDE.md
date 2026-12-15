# Tích hợp AI trong Capture Evidence

Nhánh `feature/qwen-provider` tích hợp Qwen3-VL 2B từ bản bàn giao Collector `aca4539`. Bắt đầu với [hướng dẫn cài đặt và demo TestAP](AI_MODEL_GUIDE.md). Xem [kết quả thực nghiệm và giới hạn](AI_EVALUATION_REPORT.md) trước khi dùng kết luận của model.

## Đăng ký provider

`app.py` và `scripts/check_provider.py` gọi `configure_default()`. Hàm này giữ nguyên provider đã đăng ký trước đó. Khi `SWA_AI_PROVIDER` là `qwen` hoặc chưa đặt, hàm đăng ký `QwenAnalyzer`. Đặt `SWA_AI_PROVIDER=none` trước khi mở một tiến trình mới nếu muốn thử chế độ thiếu provider. Trạng thái Configured chỉ cho biết đã đăng ký đối tượng. Ollama được gọi khi có yêu cầu phân tích.

Đoạn sau minh họa cách đăng ký thủ công trong mã ứng dụng nếu cần thay đổi timeout.

~~~python
from ai_core.analyzer import configure_analyzer
from ai_core.providers.qwen import QwenAnalyzer

configure_analyzer(QwenAnalyzer(timeout=120))
~~~

## Luồng dữ liệu

1. `application/wifi_evidence/service.py` đọc metadata TShark, tạo và kiểm tra Full Evidence. `processing/compact_evidence.py` tạo Compact cho một AP. Full ở lại máy để người dùng kiểm tra. Xem [hợp đồng đầu vào](AI_INPUT_CONTRACT.md).
2. `knowledge_base/retriever.py` chọn tối đa sáu ghi chú. Bỏ chọn **Retrieve Knowledge** để gửi danh sách trống. GUI giữ nguyên ghi chú và nguồn. Provider lấy ID và phần nội dung trước tiêu đề `## Sources` để giảm URL và metadata lặp trong prompt.
3. `ai_core/providers/qwen_prompt.py` ghép chỉ thị, Compact, Knowledge, yêu cầu đầu ra và các quan sát theo ID. Dữ liệu được mã hóa JSON, escape ký tự mở của delimiter. Giữ trạng thái unknown, false, not_applicable và các biến thể. Model tự sinh mức rủi ro, nhận định và khuyến nghị. Security Rules hoạt động riêng.
4. `ai_core/providers/qwen.py` triển khai `AIAnalyzer.analyze(evidence, knowledge)`. Mỗi lượt gửi một yêu cầu cục bộ với JSON Schema dẫn xuất từ nhánh thành công của `contracts/ai_output.schema.json`. Provider ràng buộc ID, tên model và độ dài để giới hạn đầu ra. Không tự sửa nội dung. Xem [hợp đồng đầu ra](AI_OUTPUT_CONTRACT.md).
5. `processing/validate_ai_output.py` kiểm tra schema 1.0.0, assessment ID, Evidence ID và Knowledge ID. Các tham chiếu tồn tại vẫn có thể đi kèm diễn giải sai. Tab **AI Analysis** đặt các giá trị trực tiếp từ Compact cạnh nhận định để người dùng đối chiếu.
6. `gui/pages/capture_evidence.py` thực hiện inference trên worker, gọi `analyze_with_cancel` khi provider hỗ trợ, giữ `analyze` cho các provider khác. Khi trả lỗi, GUI hiển thị mã và mô tả, giữ nguyên bằng chứng.

## Kiểm thử

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_wifi_evidence_contracts.py tests/test_qwen_provider.py
.\.venv\Scripts\python.exe -m scripts.check_provider examples/compact/wpa3_personal.json --metrics
$env:SWA_QWEN_E2E = '1'
.\.venv\Scripts\python.exe -m pytest -q -rs tests/test_qwen_gui.py
~~~

Lệnh đầu chạy ngoại tuyến với phản hồi giả lập. Hai lệnh Python cuối cần Ollama thật. Kiểm thử GUI còn cần Tk, Scapy và TShark. CLI chỉ nhận Compact synthetic, hỗ trợ `--no-knowledge` và `--provider module:factory` cho factory tin cậy. `GROUND_TRUTH.json` chỉ dùng khi chấm sau inference.

## Bàn giao

Giữ nguyên ba schema và pipeline Collector. Thực hiện `git diff --cached --check` và chạy pytest trước khi gửi Pull Request. Không đưa PCAP, dữ liệu nhận diện, model, cache, token, cấu hình riêng hoặc môi trường ảo lên Git. Linux Live Capture và Administrator Assessment nâng cao nằm ngoài luồng demo này.
