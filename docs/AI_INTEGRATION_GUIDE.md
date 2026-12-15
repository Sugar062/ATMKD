# Bàn giao tích hợp AI cho Secure Wave Analyzer

## Chạy ứng dụng và tạo đầu vào

Nhánh phát triển hiện tại là `feature/linux-collector`. Trên Ubuntu đã cài dependencies, chạy từ thư mục dự án.

```bash
cd ~/ATMKD
bash scripts/run_ubuntu.sh
```

Với Live, chọn AP được phép trong **Wi-Fi Scanner** và dùng **Start Assessment**. Với file, dùng **Import & Capture → Import PCAP / PCAPNG**, chọn BSSID rồi dùng **Save Assessment** để lưu hồ sơ riêng. Chọn PCAP từ hộp nhập của **Legacy Configuration Tools** cũng mở trang **Import & Capture**. CSV/JSON, khảo sát và nhập thủ công dạng snapshot vẫn là đường tương thích riêng.

Live và Import dùng chung `PcapReader → Assessment → WifiEvidenceService.build_evidence → Compact + Technical Rules + Knowledge`. AI chỉ nhìn thấy envelope theo [analyzer_input.schema.json](../contracts/analyzer_input.schema.json). Khi chưa cấu hình provider, thu/nhập và lưu đầu vào vẫn hoàn tất. Lỗi AI không phủ nhận bằng chứng đã thu.

## Hợp đồng và phương pháp

- `ai_input.json` chứa `evidence` và `knowledge`. `evidence` là [Compact Evidence](../contracts/compact_input.schema.json), có `assessment_context` 1.1.0 chứa acquisition source, processing method, scope, evidence quality, technical checks và methodology. Source có thể là `live_capture`, `import_capture` hoặc `mock`. Enum `assessment_mode` cũ vẫn chỉ cách xử lý để các file cũ đọc được.
- IDs của variant và event cho phép truy lại frame ranges trong Full Evidence. Value đã giải mã `false` khác với trạng thái `unknown`, và `reason` phân biệt trường không thấy, thiếu hỗ trợ và lỗi biểu diễn. Không gán risk tổng thể vào input.
- Knowledge được [truy xuất tại chỗ](../knowledge_base/retriever.py) dựa trên các giá trị đã giải mã theo từng variant, bao phủ PMF, cipher, profile và giới hạn phạm vi. Ngân sách dùng UTF-8 bytes. Nội dung thiếu chỉ là bổ sung. Tham khảo nguồn có tên, phiên bản và tình trạng hiệu lực trong [index](../knowledge_base/index.json).
- [System Prompt](../ai_core/prompt.py) và [rubric chạy thực tế](../processing/methodology.py) dùng chung cho Capture. Model có thể dùng `rule_disagreements` để phản biện một kiểm tra, kèm refs phù hợp. Rules gốc được giữ nguyên. [Phương pháp](SECURITY_ASSESSMENT_METHODOLOGY.md) giải thích LOW, MEDIUM, HIGH và giới hạn Beacon-only.
- [AI Output](../contracts/ai_output.schema.json) dùng 1.1.0 cho provider mới. Trả `evidence_state` độc lập và dùng `INSUFFICIENT_EVIDENCE` để biểu thị không đủ căn cứ gán mức. Mỗi finding có category trong phạm vi, Evidence ID, Knowledge ID và `claim={field,value}` khớp giá trị đã giải mã ở từng variant được trích. Validator kiểm schema, ID, mức rủi ro so với findings, quan hệ category–field–topic và một số phát biểu vượt phạm vi xác định được. Validator chưa xác minh mọi lập luận bằng ngôn ngữ tự nhiên.

## Gắn provider và phát lại một assessment

Interface ổn định là [AIAnalyzer](../ai_core/interface.py) với `analyze(evidence, knowledge)`. Model local có thể tự cài interface, dùng `ai_core.prompt.SYSTEM` và trả dict cùng hợp đồng. OpenAI-compatible dùng lại endpoint/protocol/timeout/TLS/custom headers từ transport hiện có. Provider được đăng ký cho tiến trình đang chạy. Lưu cấu hình provider trong Settings chưa bật Capture AI. Dùng **Enable Saved Provider for This Session** để bật Capture AI sau khi kiểm tra đích. Khi chỉ mở Settings hay History, ứng dụng không gửi yêu cầu. Khi provider đã đăng ký, Start Assessment có thể tự chạy inference sau khi lưu dữ liệu, nên chỉ đăng ký một đích mà người dùng đã cho phép.

Ví dụ phát lại trên Ubuntu. Các biến môi trường bên dưới phải được đặt qua cấu hình phiên hoặc kho bí mật của bạn.

```bash
PYTHONPATH=.:src .venv/bin/python - /path/to/private/assessment <<'PY'
import os
import sys
from ai_core.analyzer import configure_analyzer, reset_analyzer
from ai_core.providers.openai_compatible import CaptureOpenAIAnalyzer
from application.wifi_evidence.workflow import analyze_saved
from secure_wave.ai.provider import ProviderSettings

settings = ProviderSettings(
    base_url=os.environ["SECURE_WAVE_AI_BASE_URL"],
    model=os.environ["SECURE_WAVE_AI_MODEL"],
    api_protocol=os.environ["SECURE_WAVE_AI_PROTOCOL"],
    response_format="prompt-only",
)
configure_analyzer(CaptureOpenAIAnalyzer(settings, os.environ["SECURE_WAVE_AI_KEY"]))
try:
    print(analyze_saved(sys.argv[1]))
finally:
    reset_analyzer()
PY
```

Chọn `chat_completions` hoặc `responses` tương ứng với dịch vụ. Cấu hình local tương thích HTTP chỉ được dùng loopback theo lớp transport; implementation local qua interface không cần HTTP. Schema-mode tùy khả năng endpoint. Luôn chạy validator cục bộ kể cả khi API có kiểm schema. Không sửa Collector để thêm model.

`analyze_saved` đọc lại đầu vào đã lưu và kiểm Assessment ID. Hồ sơ 1.0 thiếu context được nâng cấp từ Full Evidence, ghi `ai_input_replay.json` riêng, giữ nguyên file gốc. Khi dùng bản xuất chia sẻ không có envelope, ghép `compact_evidence.json` và `retrieved_knowledge.json` theo schema; xem trước trước khi gọi adapter. Trong GUI, **Assessment History → Analyze with AI** dùng input đã có context và giữ archive nguyên trạng, kể cả manifest. Output replay được lưu riêng trong ứng dụng và hiện trong Results. Lệnh tích hợp trực tiếp bên trên tiếp tục dùng hợp đồng replay hiện tại của CLI; dùng bản sao riêng nếu cần giữ nguyên archive. Adapter mạng kiểm Knowledge theo bản cục bộ. Khi Knowledge Base thay đổi, dựng một assessment mới từ PCAPNG hoặc tạo bản replay mới có ghi phiên bản để tránh thay đổi âm thầm đầu vào.

Không gửi PCAPNG, Full Evidence, SSID/BSSID hoặc credential vào prompt. Compact còn metadata radio nên có thể liên kết với dữ liệu khác. Không đưa bí mật, HTTP headers hoặc full request chứa header vào log/hồ sơ. Output API thực chưa được kiểm thử trong đợt này; chỉ transport mô phỏng và validator được nghiệm thu cục bộ.

## Mẫu và đánh giá model

- [Input mẫu giảm định danh](../examples/ai_handoff/synthetic_transition_input.json).
- [Response mẫu hợp lệ](../examples/ai_handoff/synthetic_transition_response.json). Đây là ví dụ định dạng tổng hợp, không được nạp vào prompt, không làm default output và không phải đáp án để model lặp lại.
- Chạy `.venv/bin/python -m pytest -q tests/test_unified_security_pipeline.py` để kiểm cả hai HTTP body giả, trạng thái Unknown, trace refs, cấu hình và các phản hồi bị từ chối.
- Đặt `SECURE_WAVE_PRIORITY_CAPTURE` trỏ tới PCAPNG được phép của phiên 223 Beacon để chạy thêm hồi quy thật. Không đưa file riêng vào repository.
- Khi có model, dùng tập capture độc lập và cấu hình AP đã kiểm chứng. Kiểm phần quan sát trước, rồi checking profile và risk scenario của từng finding. Ghi tỷ lệ thiếu dẫn chứng, ID hợp lệ nhưng không liên quan, vượt phạm vi và abstention đúng. Kiểm cùng capture qua Live/Import và đánh giá kết quả trước khi bật gửi mạng mặc định.
