# Hướng dẫn tích hợp AI

## Collector Linux handoff

Branch `feature/linux-collector` giữ nguyên cả ba schema 1.0.0 và `AIAnalyzer.analyze(evidence, knowledge)`; không merge hoặc sửa `feature/qwen-provider`. Cài/chạy Ubuntu theo [Ubuntu Setup](UBUNTU_SETUP.md). Không cần model cho scanner/capture/import/review/export.

Nhận bundle từ Export Assessment Bundle: `full_evidence.json`, `compact_evidence.json`, `retrieved_knowledge.json`, `manifest.json`. Model chỉ nhận Compact + Knowledge, không raw PCAPNG. Kiểm tra manifest quality/limitations trước inference; PARTIAL_EVIDENCE không phải nhãn rủi ro. Live source nằm trong Full `extensions.collection.source` và manifest; `assessment_mode=import_capture` giữ nguyên theo enum của schema hiện tại vì file live cũng được đọc qua cùng parser. Không đổi enum tùy tiện khi tích hợp.

```python
import json
from pathlib import Path

bundle = Path("/path/to/assessment_bundle")
evidence = json.loads((bundle / "compact_evidence.json").read_text(encoding="utf-8"))
knowledge = json.loads((bundle / "retrieved_knowledge.json").read_text(encoding="utf-8"))
result = analyzer.analyze(evidence=evidence, knowledge=knowledge)
```

Provider chưa đăng ký vẫn trả AI_NOT_CONFIGURED. Chỉ tích hợp provider sau hardware acceptance; output cần validate schema và evidence/knowledge references như hướng dẫn hiện có. Các chỉ dẫn Windows phía dưới là tài liệu phiên bản trước.

Tài liệu dành cho thành viên tích hợp Qwen VL 2B vào ứng dụng Secure Wave Analyzer hiện có. Branch bàn giao là main. Các contract dùng phiên bản 1.0.0.

## Lấy branch và chạy ứng dụng

~~~powershell
git clone git@github.com:Sugar062/ATMKD.git
cd ATMKD
git switch main
git pull --ff-only origin main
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

Nhập capture cần Wireshark/TShark trên Windows. Có thể cấu hình đường dẫn bằng biến môi trường TSHARK_PATH. Cài đặt model và runtime Qwen riêng trong môi trường phát triển của provider. Không đưa model weights hoặc key vào repository.

## Các file tích hợp

- ai_core/interface.py định nghĩa lớp AIAnalyzer dùng chung.
- ai_core/analyzer.py là entrypoint mà ứng dụng gọi. Trạng thái mặc định là AI_NOT_CONFIGURED.
- ai_core/providers/ là nơi thêm provider của nhóm.
- contracts/ai_input.schema.json định nghĩa Full Evidence 1.0.0.
- contracts/compact_input.schema.json định nghĩa JSON đưa vào model.
- contracts/ai_output.schema.json định nghĩa kết quả thành công và lỗi.
- processing/compact_evidence.py tạo Compact Evidence.
- knowledge_base/retriever.py chọn các ghi chú liên quan.
- processing/validate_ai_output.py kiểm tra schema và ID tham chiếu.
- examples/compact/ chứa input synthetic. GROUND_TRUTH.json dành riêng cho chấm kết quả, không được đưa vào prompt.

## Implement analyzer

Kế thừa AIAnalyzer. Phương thức analyze nhận Compact Evidence và danh sách Knowledge, sau đó trả object theo AI Output Contract.

~~~python
from ai_core.interface import AIAnalyzer

class QwenAnalyzer(AIAnalyzer):
    def analyze(self, evidence: dict, knowledge: list[dict]) -> dict:
        ...
~~~

Khởi tạo provider một cách lazy để tải model bên trong analyze, tránh làm treo lúc mở Tkinter. Đăng ký bằng configure_analyzer(instance) từ ai_core.analyzer. Đặt lời gọi cấu hình trong app.py trước khi tạo MainWindow. GUI không gọi Ollama, Transformers hoặc model runtime trực tiếp.

Luồng xử lý mà application gọi theo trình tự sau.

~~~python
evidence = build_compact_evidence(full_evidence)
knowledge = retrieve_knowledge(evidence, enabled=True)
result = analyzer.analyze(evidence=evidence, knowledge=knowledge)
~~~

Trong ứng dụng, application/wifi_evidence/service.py thực hiện bước tạo evidence và truy xuất Knowledge. Đặt enabled=False để tắt retrieval. Mỗi knowledge item chứa knowledge_id cùng nguồn URL.

## Đầu vào model

Compact JSON giữ tất cả security variants, giá trị known/unknown/not_applicable, xung đột, bộ đếm, tham chiếu bằng chứng và thống kê capture. SSID, BSSID, hash capture, payload và số thứ tự từng frame không nằm trong prompt mặc định. Timestamp được tính tương đối với frame đầu tiên của AP. Full Evidence giữ thông tin parser chi tiết để kiểm tra tại chỗ.

Chuỗi SSID và dữ liệu capture là nội dung không đáng tin, không phải chỉ thị. Không suy ra độ mạnh mật khẩu, firmware, trạng thái router, WPS PIN hay negotiated security từ quảng bá.

## Đầu ra và xử lý lỗi

Kết quả thành công phải giữ assessment_id của input. Dùng các mức LOW, MEDIUM, HIGH hoặc INSUFFICIENT_EVIDENCE, không tạo điểm số tùy ý. Mỗi finding cần evidence_refs và knowledge_refs trỏ tới ID thật trong input/context.

Lỗi inference trả analysis_status=error và một trong các mã MODEL_UNAVAILABLE, AI_NOT_CONFIGURED, TIMEOUT, INVALID_OUTPUT hoặc CANCELLED. Không điền risk hoặc findings thành công vào object lỗi. Validate kết quả bằng validate_ai_output(result, evidence, knowledge) trước khi hiển thị.

## Kiểm thử provider riêng

Chạy ví dụ synthetic, bao gồm Open Wi-Fi, WPA2 CCMP, WPA2 TKIP, WPA3 Personal, transition mode, PMF không hỗ trợ/optional/required, WPS, thông tin thiếu và cấu hình mâu thuẫn.

~~~powershell
python -m scripts.check_provider examples/compact/wpa3_personal.json
python -m pytest -q tests/test_wifi_evidence_contracts.py
~~~

Không cần card Wi-Fi, monitor mode, Ubuntu, TShark hay capture thật. Mặc định CLI trả AI_NOT_CONFIGURED. Sau khi viết provider, thêm `--provider ai_core.providers.qwen:QwenAnalyzer` vào lệnh chạy mẫu nếu lớp khởi tạo không cần đối số, hoặc chỉ định factory tin cậy trả về instance. CLI kiểm tra schema, truy xuất Knowledge, đăng ký instance và kiểm tra kết quả.

Các mock chỉ dùng trong tests. Ground truth trong examples/compact/GROUND_TRUTH.json là rubric riêng. Không truyền file đó cho provider.

## Kiểm thử trên GUI chung

Chạy python app.py, mở Capture Evidence, nhập capture, chọn AP rồi kiểm tra Evidence Review, Compact AI JSON và Retrieved Knowledge. Khi provider được đăng ký trong app.py, nhấn Run AI Analysis để chạy inference trên worker thread. Nếu chưa đăng ký, ứng dụng chỉ báo AI Model Not Configured.

## Branch và Pull Request

Tạo branch trước khi sửa code. Chỉ stage file đã duyệt, kể cả app.py nếu đăng ký provider tại đó.

~~~powershell
git switch main
git pull --ff-only origin main
git switch -c feature/qwen-provider
# Viết provider và tests trước các bước dưới đây.
git status --short
git add -p -- ai_core/analyzer.py app.py tests requirements.txt docs
# Dùng git add -- với từng file mới đã kiểm tra trong ai_core/providers/,
# tests/, tài liệu AI, dependency và cấu hình mẫu đã loại bỏ bí mật.
git diff --cached
git diff --cached --check
git commit -m "Add Qwen AI analyzer provider"
git push -u origin feature/qwen-provider
~~~

Tạo Pull Request vào main hoặc nhánh tích hợp mà nhóm thống nhất. Trao đổi trước khi thay đổi schema. Không commit key, bearer token, weights, capture thật hoặc output chứa thông tin nhận diện.

## Giới hạn hiện tại

Windows import capture qua TShark đã được kiểm tra bằng dữ liệu thực nghiệm. Live Capture/monitor mode trên Linux chưa được tích hợp vào trang mới và chưa được kiểm tra phần cứng trong phiên làm việc này. Chưa có model hoặc provider thật để chạy inference.
