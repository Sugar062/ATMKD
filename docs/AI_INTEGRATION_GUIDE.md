# Bàn giao tích hợp AI cho Secure Wave Analyzer

For the optional direct local Qwen3 base + LoRA runtime, installation, Ubuntu environment settings, and use in **Analyze with AI**, see [Local Qwen Setup](LOCAL_QWEN_SETUP.md).

## Chạy ứng dụng và tạo đầu vào

Level 2 được phát triển trên nhánh `feature/advanced-passive`. Trên Ubuntu đã cài dependencies, chạy từ thư mục dự án.

```bash
cd ~/ATMKD
bash scripts/run_ubuntu.sh
```

Với Live, chọn AP được phép trong **Wi-Fi Scanner** và dùng **Start Assessment**. Với file, dùng **Import & Capture → Import PCAP / PCAPNG**, chọn BSSID rồi dùng **Save Assessment** để lưu hồ sơ riêng. Chọn PCAP từ hộp nhập của **Legacy Configuration Tools** cũng mở trang **Import & Capture**. CSV/JSON, khảo sát và nhập thủ công dạng snapshot vẫn là đường tương thích riêng.

Live và Import dùng chung `PcapReader → Assessment → WifiEvidenceService.build_evidence → Compact + Technical Rules + Knowledge`. AI chỉ nhìn thấy envelope theo [analyzer_input.schema.json](../contracts/analyzer_input.schema.json). Khi chưa cấu hình provider, thu/nhập và lưu đầu vào vẫn hoàn tất. Start Assessment lưu bộ dữ liệu và kết thúc ở **AI Input Ready** (hoặc **AI Model Not Configured**). Phân tích AI là thao tác riêng do người dùng chọn.

## Hợp đồng và phương pháp

- `ai_input.json` chứa `evidence` và `knowledge`. `evidence` là [Compact Evidence](../contracts/compact_input.schema.json), có `assessment_context` chứa acquisition source, processing method, scope, evidence quality, technical checks và methodology. Source có thể là `live_capture`, `import_capture` hoặc `mock`. Enum `assessment_mode` cũ vẫn chỉ cách xử lý để các file cũ đọc được.
- IDs của variant và event cho phép truy lại frame ranges trong Full Evidence. Value đã giải mã `false` khác với trạng thái `unknown`, và `reason` phân biệt trường không thấy, thiếu hỗ trợ và lỗi biểu diễn. Không gán risk tổng thể vào input.
- Knowledge được [truy xuất tại chỗ](../knowledge_base/retriever.py) dựa trên các giá trị đã giải mã theo từng variant, bao phủ PMF, cipher, profile và giới hạn phạm vi. Ngân sách dùng UTF-8 bytes. Nội dung thiếu chỉ là bổ sung. Tham khảo nguồn có tên, phiên bản và tình trạng hiệu lực trong [index](../knowledge_base/index.json).
- [System Prompt](../ai_core/prompt.py) và [rubric chạy thực tế](../processing/methodology.py) dùng chung cho Capture. Model có thể dùng `rule_disagreements` để phản biện một kiểm tra, kèm refs phù hợp. Rules gốc được giữ nguyên. [Phương pháp](SECURITY_ASSESSMENT_METHODOLOGY.md) giải thích LOW, MEDIUM, HIGH và giới hạn Beacon-only.
- [AI Output](../contracts/ai_output.schema.json) dùng 1.1.0 cho provider mới. Trả `evidence_state` độc lập và dùng `INSUFFICIENT_EVIDENCE` để biểu thị không đủ căn cứ gán mức. Mỗi finding có category trong phạm vi, Evidence ID, Knowledge ID và `claim={field,value}` khớp giá trị đã giải mã ở từng variant được trích. Validator kiểm schema, ID, mức rủi ro so với findings, quan hệ category–field–topic và một số phát biểu vượt phạm vi xác định được. Validator chưa xác minh mọi lập luận bằng ngôn ngữ tự nhiên.

## Trường giữ nguyên và phần bổ sung Level 2

- Level 1 tiếp tục đọc với context `1.1.0`. Level 2 dùng context `1.2.0` và `capture_profile = advanced_passive`. Phiên bản bao Full/Compact vẫn là `1.0.0`; các trường bổ sung là tùy chọn trong schema. PCAPNG đã giảm dữ liệu do ứng dụng tạo có dấu định dạng để dùng lại cùng cách xử lý khi nhập vào một hồ sơ mới.
- `observations.connection_events[]` có `subtype`, `role`, `features`, `count` và `evidence_refs`. Đọc vai trò để phân biệt yêu cầu, phản hồi và sự kiện quan sát được. AKM, cipher và PMF trong sự kiện yêu cầu là cấu hình được đề nghị. Chúng độc lập với `advertised_security`.
- `observations.advanced_passive` cung cấp `event_counts`, `authentication_failures`, `disconnect_events`, `advertisement_inconsistencies` và `negotiation_status`. So sánh không tương thích có refs cho cả yêu cầu và quảng bá. `negotiated_security` giữ `unknown` vì không liên kết các frame với một phiên kết nối cụ thể. Khi không có sự kiện, các nhóm trống và connection status giữ `unknown`.
- Output giữ `schema_version = 1.1.0`. Có thể dùng category `management_event` trong `positive_findings` để ghi nhận một giá trị cố định đã quan sát. `claim.field`, `claim.value`, Evidence ID và Knowledge ID phải khớp loại sự kiện. Dùng AKM, cipher và PMF từ yêu cầu làm quan sát, tránh trình bày chúng như bằng chứng AP đã chấp nhận. System Prompt ở phiên bản `1.2.0`.
- RAG vẫn cung cấp giới hạn chung cho Beacon-only. Các topic về kết nối hoặc ngắt kết nối chỉ được thêm khi có sự kiện phù hợp.
- Hồ sơ cũ chỉ đọc. Dùng bản sao riêng nếu cần thử CLI replay với archive cũ. GUI lưu output replay riêng khỏi archive.

## Gắn provider và phát lại một assessment

Interface ổn định là [AIAnalyzer](../ai_core/interface.py) với `analyze(evidence, knowledge)`. Model local có thể tự cài interface, dùng `ai_core.prompt.SYSTEM` và trả dict cùng hợp đồng. OpenAI-compatible dùng lại endpoint/protocol/timeout/TLS/custom headers từ transport hiện có. Provider được đăng ký cho tiến trình đang chạy. Lưu cấu hình provider trong Settings chưa bật Capture AI. Dùng **Enable Saved Provider for This Session** để bật Capture AI sau khi kiểm tra đích. Khi chỉ mở Settings hay History, ứng dụng không gửi yêu cầu. Dùng **Analyze with AI** để phát lại đầu vào đã lưu khi provider được đăng ký và người dùng đã cho phép gửi đến đích đó.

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

## Connected Assessment và context 1.3.0

**Start Assessment** dùng cùng pipeline cho Passive và Connected. Passive tiếp tục dùng context `1.2.0`. Connected bổ sung `assessment_context.assessment_profile = connected`, context `1.3.0` và nhóm `evidence.connected`. Trường `scope` cũ vẫn mô tả phần capture thụ động. Level 1 và Level 2 không cần migration. Provider tiếp tục dùng `analyze(evidence, knowledge)`, và AI Output giữ envelope `1.1.0`.

- `connected.status` và `outcome` ghi kết quả phần kết nối. Nếu chưa xác minh phiên kết nối, các nhóm dữ kiện tương ứng trống và Evidence thụ động giữ nguyên. Kết nối không thành công không xác nhận mật khẩu sai hoặc một lỗ hổng.
- `connected_security` có Evidence ID `connected-link`, nguồn `local_connection` và các giá trị xác minh cho USB đó. Protocol hoặc AKM có thể là `null`. Cipher và PMF hiện giữ `null` vì chưa có nguồn xác minh đáng tin cậy trong worker. `network_configuration` dùng `connected-network`, nguồn `operating_system_metadata` và các giá trị đã giảm định danh theo IPv4/IPv6.
- `verification` ghi loại phép thử, chính sách do người dùng cung cấp và kết quả TCP quan sát. Evidence ID có dạng `connected-<kind>`. RAG dùng topic liên quan đến dữ kiện đã quan sát. Bản AI Input và bản xuất chia sẻ loại địa chỉ IP/BSSID, DNS/gateway thực và đích thử.
- Model dùng `connected_observation` trong `positive_findings` khi claim khớp một trường đã quan sát và Knowledge ID liên quan. `connected_policy` có thể ghi nhận rủi ro trong phạm vi đúng một đích thực sự tiếp cận được dù người dùng khai báo đường đi phải bị chặn. Model giải thích điều kiện và chọn severity theo rubric. Không dùng kết quả bị từ chối hoặc timeout để xác nhận isolation.
- Hồ sơ và gói chia sẻ giữ cùng dạng envelope và quy trình replay hiện có. Tiếp tục chọn chủ động **Analyze with AI** khi được phép. Các bài kiểm tra Connected hiện dùng fixture, mock và kiểm schema ngoại tuyến.

## Connected-only khi thiếu Passive Evidence

Nếu helper đã xác nhận khôi phục USB và phiên Managed xác minh được đúng BSSID, ứng dụng có thể lưu Partial Assessment dù khâu Passive thất bại. Context `1.4.0` dùng `scope = connected_only`, `acquisition_source = local_connection`, `processing_method = networkmanager_metadata`, `passive_status = unavailable` và `evidence_quality = PARTIAL_EVIDENCE`. Full/Compact đánh dấu `assessment_mode = connected_only`. Envelope của provider và các hồ sơ `1.1.0`, `1.2.0`, `1.3.0` vẫn đọc theo hợp đồng cũ.

Hồ sơ có năm tệp JSON. Manifest chỉ liệt kê các tệp tồn tại sau khi kiểm tra staging. Advertised Security và các sự kiện Passive rỗng, metadata capture chưa xác định, PCAPNG không được tạo để lấp chỗ trống. Không dùng kết nối USB để suy ra khả năng bảo mật được quảng bá. Bản chia sẻ giữ trạng thái thiếu Passive, đồng thời bỏ chi tiết chẩn đoán cục bộ. Không có nhánh replay hay RAG riêng.
