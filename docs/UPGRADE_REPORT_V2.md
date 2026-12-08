# Báo cáo nâng cấp Secure Wave Analyzer — AI Edition V2

Ngày thực hiện: **07/12/2026**. Workspace: `C:\Users\SUGARLAP\Secure-Wave-Analyzer`. Phiên bản ứng dụng: **2.1.0**.

## 1. Tổng quan và phạm vi giữ nguyên

Mục tiêu là làm cho ứng dụng hiện tại dễ cấu hình AI, dễ đọc kết quả và dễ quản lý mã nguồn hơn. Đây là phát triển tiếp từ repository nền tảng, không xây dựng lại ứng dụng.

Trước nâng cấp, AI chỉ gọi Chat Completions; nhiều màn hình dùng JSON hoặc dictionary, người dùng phải chạy Rules và AI riêng, History/Reports tách nhau. V2 bổ sung Responses, đơn giản hóa cấu hình, hợp nhất Analyze Network và trình bày kết quả theo hai mức đọc.

Giữ nguyên Python/Tkinter/ttk/SQLite/Windows/giao diện tiếng Anh; **12 tiêu chí,18 rules,Quick9/Advanced18,LOW/MEDIUM/HIGH,maxseverity sau grouping**, provenance/missing/conflict và tài liệu nghiên cứu. Đối chiếu AST xác nhận điều kiện nghiệp vụ trong Security Rules không đổi; không có thay đổi severity hoặc rule cần phê duyệt lại. Minimum12 vẫn là policy của dự án.

Không triển khai IDS, Attack Detection, tấn công, huấn luyện AI, web app, framework GUI mới hoặc EXE. Không reset/push Git, không sửa cấu hình Codex, không cài công cụ hệ thống và không dùng API key thật.

## 2. Audit và bảo toàn trước khi sửa

Đã đọc README, PROJECT_STATUS, User Guide, Source Code Map và các module GUI/AI/assessment/database/reports; lập inventory imports và phân loại runtime/tests/tools/docs/research/archive/generated/cache/data/venv.

Git status có nhiều file chưa commit từ các phase trước. Đã lưu bản đối chiếu **170 file nguồn/tài liệu/config** và manifest hash vào `.local/upgrade-v2/before`; không dùng Git reset để làm sạch. Các file mới của V2 được tạo hoặc di chuyển có bảng kê ở cuối báo cáo.

SQLite trước nâng cấp có **3 scans và3 assessments AI Edition**, không có AI explanation/provider settings. PRAGMA integrity_check trả `ok`. Đã sao lưu bằng SQLite backup API vào `.local/upgrade-v2/user_database_backup.db`; không in SSID/BSSID thật trong báo cáo. Hash và số record được đối chiếu sau nâng cấp.

Baseline được chạy lại: **172 passed**, không mặc định con số171 trong tài liệu cũ. JUnit baseline nằm `.local/upgrade-v2/baseline.xml`.

## 3. Chức năng trước và sau

| Chức năng | Trước nâng cấp | Sau nâng cấp | Trạng thái |
|---|---|---|---|
| API protocol | Chỉ Chat Completions | Chat và Responses, body/extractor riêng | Implemented, HTTP mocks |
| Responses reasoning/refusal/incomplete | Chưa có | Duyệt assistant output_text, bỏ reasoning, reject refusal/failed/incomplete | Tested bằng mock |
| Streaming | Chưa có | SSE tùy chọn, yêu cầu terminal event, bounds/timeout | Tested bằng mock, chưa live provider |
| AI Settings | Form tham số kỹ thuật dài | Basic/Advanced thu gọn, hints, masked key Show/Hide | Real Tk kiểm thử |
| Fetch Models | Chưa có | GET /models hoặc catalog URL, combobox và manual ID | Mocked HTTP; không chứng minh inference |
| TOML import | Chưa có | File do người dùng chọn, chọn provider, masked preview, không sửa nguồn | Tested |
| Custom headers | Chưa có | Review/permission riêng, secret storage như key, không SQLite plaintext | Contract/session tested |
| Test Connection | Thông báo tương đối chung | Đúng protocol/model/endpoint, HTTP/time/validation/category và gợi ý | Mocked HTTP |
| Analyze Network | Rules rồi AI hai thao tác | Một workflow, optional AI, preview/consent, giữ rules khi skip/error | Tk/worker/HTTP mock tested |
| AI retry | Người dùng thao tác lại thủ công | Retry AI riêng trên cùng assessment ID | Tested, không thêm assessment |
| Menu |8 trang |6 trang; Import trong Assessment, Reports trong History | Tested |
| Scanner/details | Nhiều metadata thô | Tên thân thiện, nhóm General/Security/Signal/Source, raw tùy chọn | Tested; Native/Netsh thực tế |
| PHY/signal | Mã số hoặc dễ nhầm đơn vị | HE10→802.11ax/EHT11→802.11be theo Microsoft; % khác dBm | Mapping verified; không suy unknown |
| Assessment display | Bảng18rules/dictionary mặc định | Overview và Technical Details đầy đủ evidence/source/refs | Tested |
| Risk=null | Risk Unassigned nổi bật | No Risk Findings / Available Data / Insufficient Evidence | Presentation tested, engine không đổi |
| Manual Input | Một danh sách field kỹ thuật | Nhóm cấu hình, label/hints/Unknown, note/verification | Implemented; typed validation retained |
| Import summary | Chủ yếu bảng kỹ thuật | Matched/skipped/imported/time/target/conflict;0records có lý do | Logic/fixtures tested |
| History | Tách Reports, phụ thuộc working selection | Search/filter/local time/AI status/direct selected-ID export | Tested |
| Compare | JSON | Bảng checks/values/groups, scope change không là risk tăng | Tested |
| PDF | Dump findings/evidence chi tiết | User report trước, Technical Appendix sau | Rendered và xem trực quan |
| CSV/JSON | Technical export | Giữ technical data, CSV injection guard, secret keys loại bỏ | Tested |
| Dashboard | Text/dictionary thống kê | Cards và recent assessments thật, không gộp null/LOW | Implemented |
| Cấu trúc | Nhiều package ở root, GUI monolith | src/secure_wave + gui/pages + docs theo mục đích | Regression tested |
| Legacy tests/data |53tests gốc, SQLite history | Giữ nguyên tests và dữ liệu | Verified |

## 4. Kiến trúc trước và sau

Cây dưới đây chỉ thể hiện các thành phần liên quan, không liệt kê nội dung venv/cache:

```text
Trước
app.py
ai/ application/ collectors/ domain/ importers/
infrastructure/ normalization/ security/
gui/edition_pages.py + GUI legacy
core/ database/ config/ utils/
docs/00..18_*.md + research/ phases/ design/ evaluation/
data/ .venv/ .venv-phase0/

Sau
app.py
src/secure_wave/
  ai/ application/ collectors/ domain/ importers/
  infrastructure/ normalization/ security/ reports/ paths.py
gui/
  main_window.py components.py workers.py
  pages/{dashboard,scanner,assessment,devices,history,settings}.py
core/ database/ config/ utils/         # compatibility và legacy đang dùng
docs/
  user/ developer/ research/ phases/ archive/ assets/v2/
  PROJECT_STATUS.md UPGRADE_REPORT_V2.md
tests/ tools/ data/
README.md CHANGELOG.md requirements.txt pytest.ini LICENSE
.venv/ .venv-phase0/                  # giữ nguyên
```

Không ép toàn bộ legacy vào src: giữ core/database/utils/config để giảm rủi ro với53tests và tài nguyên hiện có. `app.py` vẫn là launcher, tự thêm workspace/src vào path của process; pytest.ini và các tool entry point được cập nhật. Không đổi PYTHONPATH hệ thống.

GUI legacy không còn được runtime hoặc tests import đã chuyển vào `docs/archive/legacy_gui`. Mã này giữ để đối chiếu, không phải entry point. Core business/database/vendor đang được sử dụng vẫn giữ tại chỗ. `core/edition_reports.py` là compatibility facade; exporter thực tế nằm trong src/secure_wave/reports.

Tài liệu user/developer/research được phân loại; research references/criteria/rules/traceability và báo cáoPhase0–9 được bảo toàn. Markdown links được tính lại từ vị trí cũ, rồi kiểm tra. Không di chuyển DB/credentials/venvs/PDF tham khảo/Git metadata. Cache có thể tái tạo của các package đã chuyển được giữ trong .local thay vì xóa dữ liệu không rõ nguồn.

## 5. AI API Changes

### Chat và Responses

Chat gửi `messages`, tokenparameter Chat đã chọn và `response_format` khi hỗ trợ. Responses gửi `instructions+input`, `max_output_tokens`, `text.format`; không tái sử dụng body Chat. Response extraction duyệt mọi assistant message/output_text, không giả output[0] là text. Refusal/incomplete/failed bị từ chối, không biến thành analysis thành công.

SSE là tùy chọn. Eventstream phải kết thúc đúng, có bounds/time limits; không dùng partial JSON. Không tự đổi protocol/streaming sau một request đã gửi. **Inference không retry tự động**, kể cả khi retries setting=1; setting đó chỉ áp dụng model-catalog GET.

FetchModels nhận data[].id, giữ ModelID hiện có khi lỗi/rỗng. Catalog khác origin phải được xác nhận endpoint chính xác trước khi gửi credentials. Redirect bị chặn và TLS verification giữ nguyên.

### Settings, TOML và credentials

Basic là name/protocol/base/key/model và các thao tác chính. Advanced thu gọn chứa catalog/timeouts/temperature/tokenlimit/format/SSE/GETretry/customheaders. Hints giải thích từng trường; Chat-only token parameter bị disable trong Responses.

TOML dùng tomllib, tối đa64KB, chỉ file người dùng chủ động chọn. Có lựa chọn provider và masked preview. Chỉ đọc các trường liên quan; bỏ review_model/features/sandbox/web_search; không sửa config.toml gốc hoặc tìm secrets ngoài workspace.

API key và mọi custom-header value được bảo vệ như secrets: Credential Manager hoặc session fallback, không lưu plaintext SQLite. Header names/permission flags là metadata. Không tự sao chép toàn bộ headers Codex; không giả User-Agent hoặc thay Host/Authorization bằng header tùy ý.

TestConnection gọi inference văn bản nhỏ bằng đúng protocol/model/endpoint/auth, hiển thị thời gian/HTTP/validation status và lỗi cụ thể. Thành công text không chứng minh structured JSON; Analyze thực hiện validation riêng. Timeout cảnh báo request có thể đã được xử lý/tính phí.

### Hướng dẫn Xingchi theo cấu hình người dùng đưa

| Trường | Giá trị cần nhập |
|---|---|
| Provider Name | Xingchi API |
| API Protocol | Responses API |
| API Base URL | https://api.xingchiapi.com/v1 |
| Model Catalog URL | https://api.xingchiapi.com/v1/models |
| Model ID | gpt-6.1-sol |
| API Key | Bearer token do người dùng nhập, không có trong repository/báo cáo |
| Response Format | Prompt-only để bắt đầu; JSON modes chỉ khi provider hỗ trợ |
| Send Temperature | Tắt khi chưa xác nhận model hỗ trợ |
| Streaming | Tắt mặc định; bật khi contract provider yêu cầu/hỗ trợ |
| Custom headers | Chỉ giá trị provider cho phép ứng dụng sử dụng, có xác nhận riêng |

**Chưa xác nhận tương thích Xingchi thực tế.** Không có API key/live request được ủy quyền. Homepage truy cập được nhưng không cung cấp đủ technical contract/quyền client để xác nhận header `x-openai-actor-authorization` hoặc streaming bắt buộc. Nếu provider hạn chế client, phải xin quyền hợp lệ; không giả mạo Codex hoặc vượt access control. Model ID do người dùng nêu không được mặc định là model chính thức OpenAI.

Tài liệu kỹ thuật chính thức đã đối chiếu được dẫn trong [AI Integration](developer/ai_integration.md), gồm OpenAI reference/migration/structured outputs/models/SSE và Microsoft PHY mapping. Nguồn OpenAI không tự chứng minh hành vi của một custom gateway.

## 6. UI/UX, quy trình và ảnh kiểm thử

Menu mới: Dashboard,Wi-Fi Scanner,Security Assessment,Local Devices,Assessment History,Settings.

AnalyzeNetwork chuẩn hóa/validate snapshot → rules → lưu một assessment và hiển thị sơ bộ → previewAI nếu bật/cóprovider → confirm hoặc skip → validationAI → liên kết outcome với assessment đó. RetryAI không tạo assessment mới. Busyguard ngăn double-click; workerqueue bảo vệ Tk main thread, progress chỉ chạy khi có việc thực.

Overview không mặc định RuleID/EvidenceID/internal dictionary. TechnicalDetails vẫn có18rules và nguyên nhân/evidence/source/references. RequirementFAIL mới tăngrisk; WPA2PMF là improvement, WPSadvertisement là observation cần kiểm tra PIN riêng. Missing/conflict/completeness không bị đồng nhất với LOW.

ManualInput có nhóm/hints và có thể bỏ Unknown. Tạo ManualTarget không tạo evidence; thao tác thêm/import cần preview-confirm riêng. Import chỉ records đúngBSSID và trả summary rõ. History/report dùng selected assessment ID, thời gian dễ đọc theo local zone; compare đánh dấu scope/mode/version không tương thích thay vì nói risk tăng do UNKNOWN/NOT_ASSESSED.

Ảnh dưới là **ảnh chụp các cửa sổ Tk thật với dữ liệu SYNTHETIC và database riêng**. PrintWindow chỉ capture HWND thuộc PID của process kiểm thử; không dùng ảnh minh họa và không công bố màn hình ứng dụng khác.

| Trước | Sau |
|---|---|
| ![Assessment trước nâng cấp, synthetic](assets/v2/before-assessment.png) | ![Overview V2, synthetic](assets/v2/after-overview.png) |
| ![Settings trước nâng cấp](assets/v2/before-settings.png) | ![Basic Settings V2](assets/v2/after-settings.png) |

![Technical Details V2, synthetic](assets/v2/after-technical.png)

![History và Reports gộp trong V2, synthetic](assets/v2/after-history.png)

PDF có Executive Summary/Strengths/Issues/Improvements/Actions/AI/Limitations trước; TechnicalAppendix chứa rules/evidence/versions/sources sau. Font/spacing/wrapping/footer/page numbers được kiểm tra bằng PDFium trên báo cáo synthetic6pages. Không cần đọc phụ lục để hiểu kết luận. CSV/JSON tiếp tục phục vụ kỹ thuật.

## 7. Điều tra Netsh và target 0 evidence

Scan history người dùng có Native19,Netsh1,Native15; lượtNetsh mang nhãn cache_or_unspecified. Không có raw output của lượt cũ để chứng minh parser đã bỏ record. Kiểm tra trong audit: **Native20,Netsh raw20BSSID lines,parser20**, không mất record. Quét thật sau refactor ngày07/12/2026 lúc22:21 (UTC+7): **Native10,Netshraw10/parsed10**, completed_notification và không warning. Số mạng thấy được có thể thay đổi theo thời điểm/visibility; không suy chênh lệch thành sự kiện bảo mật. Giữ fallback; thêm interface/band parsing, regression nhiềuinterface/SSID/BSSID/Unicode và diagnostics khi số dòng khác số parsed hoặc chỉ có1record. Không tuyên bố đã sửa một lỗi parser chưa được xác nhận.

Assessment manual mẫu 00:11:22:33:44:55 thực sự có0evidence trongDB; không có bằng chứng người dùng đã confirm một import trước đó. CreatingTarget chỉ tạo identity. V2 nêu rõ trạng thái này, không nhập giả dữ liệu thay thế, và hiển thị0import với lý do khi không khớp target.

## 8. Database và khôi phục

**V2 không đổi schema SQL hoặc vị trí database.** Bảng ai_* schema1 hiện có tiếp tục dùng; provider settings cũ nhận default cho protocol/capabilities mới. AI skipped/failed/validated được lưu trong bảng explanation sẵn có, không sửa snapshot rules.

Backup upgrade nằm `.local/upgrade-v2/user_database_backup.db`; backup migration trước đó `data/secure_wave.before-ai-edition.db` giữ nguyên. Test/UI/demo dùng DB riêng. Hash, integrity và counts userDB được xác minh lại, không mất3scans/3assessments.

Nếu cần khôi phục: đóng ứng dụng và mọi connection; sao lưu DB hiện tại; restore từ backup đã kiểm tra vào cùng vị trí. Không copy đè DB đang mở hoặc bỏ qua WAL/SHM nếu có. Không có lý do phải restore khi app hoạt động bình thường.

## 9. Kết quả kiểm thử

<!-- TEST_RESULTS -->

| Kiểm tra | Kết quả thực tế |
|---|---|
| Baseline trước sửa |172passed /0failed /0skipped |
| Sau nâng cấp |223passed /0failed /0errors /0skipped |
| Tăng coverage so baseline |51cases; giữ53tests gốc |
| Schema và Markdown links |20/20 |
| app.main startup |Exit0, DB riêng, không scan/API |
| GUI |6trang thật, workerqueue, resize và5scenario synthetic |
| Native/Netsh hardware |Audit20BSSID; sau refactor10BSSID, raw10/parsed10, Native completed_notification |
| API |MockHTTP cho2protocol;0realAPIcalls |
| SQLite user data |Hash/counts giữ nguyên, integrity_check=ok |
| Security Rules business AST |Không đổi, chỉ namespace/import paths |
| PDF |Synthetic6pages đã render/xem; CSV/JSON/failure tests |
| git diff --check |Đạt sau chuẩn hóa line endings ở4file tracked đã sửa |


Commands đã dùng:

```powershell
.venv-phase0/Scripts/python.exe -m pytest -q --junitxml=.local/upgrade-v2/baseline.xml
.venv-phase0/Scripts/python.exe -m pytest -q --junitxml=.local/upgrade-v2/final.xml
.venv-phase0/Scripts/python.exe tools/validate_design.py
.venv-phase0/Scripts/python.exe tools/startup_check.py
.venv-phase0/Scripts/python.exe tools/smoke_edition.py
.venv-phase0/Scripts/python.exe tools/verify_v2.py --capture-ui
git diff --check
```

API tests là **HTTP mock**: hai protocols, reasoning trước text, SSE, refusal/incomplete, invalidJSON/codefence/schema/IDs/status conflict, auth/permission/model/endpoint/params/rate/quota/server/TLS/timeout, catalog origin và không thêm POST ngoài ý muốn. Không phát sinh phí API thật.

GUI tests dùng Tk và worker thực với DB riêng, bao gồm AI disabled/unconfigured/cancel/error/success/retry/doubleclick và export đúng selection. Có thử resize1000×640 và1240×820, không tương đương fullDPI/multimonitor UAT. Một đợt kiểm thử trung gian phát hiện lỗi import sau refactor và lifecycle nhiều Tkroots; đã sửa, không xóa assertions để pass.

Native/Netsh là hardware scan thật. Không active LAN discovery. Npcap/TShark/Nmap chưa cài; không cài tự động. Persistentkey thật, optional capture/tools và live provider/human AI rubric chưa được kiểm chứng. Không tuyên bố AI cải thiện độ chính xác.

## 10. Hướng dẫn sử dụng nhanh

1. Chạy `.venv-phase0/Scripts/python.exe app.py` hoặc cài môi trường theoREADME.
2. Settings: nhập provider/protocol/base/model/key; Advanced khi cần, Save.
3. FetchModels: preview catalog; có thể giữ nhập tay ModelID.
4. TestConnection: xác nhận request; xem lỗi cụ thể hoặc trạng thái text inference.
5. Wi-FiScanner: Scan/SelectBSSID/NetworkDetails.
6. SecurityAssessment: Quick hoặcAdvanced, AnalyzeNetwork; IncludeAI tùy chọn và cóconfirmation.
7. Advanced: bổ sung ManualInput/ImportData, không nhập password thật, Unknown có thể bỏ.
8. AssessmentHistory: View/Compare hoặc ScanHistory. Compare khácscope có cảnh báo.
9. Chọn assessment → Preview/Export PDF/CSV/JSON trực tiếp.

Các scenario an toàn ở [User Guide](user/user_guide.md):WPA2PMF improvement,Open synthetic,legacycipher,WPA3PMFmismatch,Advancedmissing. API error/success có automatedmocktests; không cần làm yếu Wi-Fi thật hoặc gọi API mất phí.

## 11. Known Issues và phần chưa xác minh

- Chưa có key và quyền live provider, nên **không có cam kết Xingchi thực tế**, chi phí/latency/accuracy AI chưa đo.
- Custom header identity có thể chịu chính sách provider; cần quyền sử dụng hợp lệ. Chưa có chứng cứ provider bắt buộc streaming.
- FullUAT/DPI/driver khác/location-denied/adapter-off, Npcap/Scapy active discovery, TShark real capture và Nmap live còn cần thử trong phạm vi cho phép.
- JSON/ID validator không chứng minh mọi câu AI đúng ngữ nghĩa; AI luôn advisory.
- PDF Unicode tùy font máy; đã xem mẫu hiện tại nhưng không đảm bảo mọi ký tự CJK. Không cài Poppler/systemtools; dùng PDFium có sẵn.
- Chưa di chuyển toàn bộ legacy vào src vì còn imports/tests đang dùng; đây là lựa chọn giảm rủi ro, không phải chức năng bị bỏ.
- Không xóa DB, venv, credentials, researchPDF hoặc backup cần thiết; không có quyết định nghiệp vụ mới đang chờ duyệt.

## 12. Danh sách toàn bộ file thay đổi

So với preservation manifest trước lượt nâng cấp, không chỉ so với upstream HEAD vì workspace vốn có nhiều file chưa commit. MOVED/ARCHIVED vẫn giữ file gốc tương ứng ở vị trí mới. Với file chỉ đổi import/path/Markdownlink, bảng ghi rõ; không coi đó là thay đổi điều kiện bảo mật.

<!-- FILE_TABLE -->

Tổng 141 mục: MODIFIED=39, CREATED=32, ARCHIVED=22, MOVED=48. DELETED=0. Không bao gồm venv/cache/.local/generated data trong bảng nguồn; chúng được phân loại và bảo toàn riêng trong audit.

| Đường dẫn cũ | Đường dẫn mới | Hành động | Lý do | Ảnh hưởng |
|---|---|---|---|---|
| `.gitignore` | `.gitignore` | MODIFIED | Private config và SQLite sidecars được bỏ qua Git. | Cập nhật implementation theo mô tả, có regression tests. |
| `app.py` | `app.py` | MODIFIED | Launcher thêm src vào path của process, không đổi môi trường hệ thống. | Cập nhật implementation theo mô tả, có regression tests. |
| — | `CHANGELOG.md` | CREATED | Tài liệu/hướng dẫn V2 | Tài liệu/hướng dẫn V2 |
| `config/settings.py` | `config/settings.py` | MODIFIED | Version2.1.0, giữ đường dẫn database. | Cập nhật implementation theo mô tả, có regression tests. |
| `core/edition_reports.py` | `core/edition_reports.py` | MODIFIED | Compatibility facade cho import cũ. | Runtime hoặc configuration |
| `database/edition_repository.py` | `database/edition_repository.py` | MODIFIED | History/dashboard queries và AI status; không đổi schema. | Cập nhật implementation theo mô tả, có regression tests. |
| `docs/00_project_overview.md` | `docs/archive/00_project_overview.md` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Archive/lịch sử. |
| `docs/01_repository_analysis.md` | `docs/archive/01_repository_analysis.md` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `docs/IMPLEMENTATION_PLAN.md` | `docs/archive/implementation_plan_phase0_9.md` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Archive/lịch sử. |
| `gui/dashboard.py` | `docs/archive/legacy_gui/dashboard.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/dialogs/__init__.py` | `docs/archive/legacy_gui/dialogs/__init__.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/dialogs/network_details.py` | `docs/archive/legacy_gui/dialogs/network_details.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/dialogs/scan_details.py` | `docs/archive/legacy_gui/dialogs/scan_details.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/edition_pages.py` | `docs/archive/legacy_gui/edition_pages.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/reports_page.py` | `docs/archive/legacy_gui/reports_page.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/scan_history_page.py` | `docs/archive/legacy_gui/scan_history_page.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/security_analyzer_page.py` | `docs/archive/legacy_gui/security_analyzer_page.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/settings_page.py` | `docs/archive/legacy_gui/settings_page.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/widgets/__init__.py` | `docs/archive/legacy_gui/widgets/__init__.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/widgets/device_table.py` | `docs/archive/legacy_gui/widgets/device_table.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/widgets/network_table.py` | `docs/archive/legacy_gui/widgets/network_table.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/widgets/risk_badge.py` | `docs/archive/legacy_gui/widgets/risk_badge.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/widgets/stat_card.py` | `docs/archive/legacy_gui/widgets/stat_card.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `gui/wifi_networks_page.py` | `docs/archive/legacy_gui/wifi_networks_page.py` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| — | `docs/archive/README.md` | CREATED | Archive/lịch sử | Archive/lịch sử |
| — | `docs/archive/upgrade_tools/refactor_v2.py` | CREATED | Archive/lịch sử | Archive/lịch sử |
| `docs/architecture.md` | `docs/archive/upstream/architecture.md` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Archive/lịch sử. |
| `docs/database.md` | `docs/archive/upstream/database.md` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Archive/lịch sử. |
| `docs/upstream_README.md` | `docs/archive/upstream/README.md` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Archive/lịch sử. |
| `docs/user_guide.md` | `docs/archive/upstream/user_guide.md` | ARCHIVED | Không còn được runtime/tests dùng; giữ nguồn để đối chiếu. | Archive/lịch sử. |
| — | `docs/assets/v2/after-history.png` | CREATED | Ảnh cửa sổ Tk thật, synthetic data | Ảnh cửa sổ Tk thật, synthetic data |
| — | `docs/assets/v2/after-overview.png` | CREATED | Ảnh cửa sổ Tk thật, synthetic data | Ảnh cửa sổ Tk thật, synthetic data |
| — | `docs/assets/v2/after-settings.png` | CREATED | Ảnh cửa sổ Tk thật, synthetic data | Ảnh cửa sổ Tk thật, synthetic data |
| — | `docs/assets/v2/after-technical.png` | CREATED | Ảnh cửa sổ Tk thật, synthetic data | Ảnh cửa sổ Tk thật, synthetic data |
| — | `docs/assets/v2/before-assessment.png` | CREATED | Ảnh cửa sổ Tk thật, synthetic data | Ảnh cửa sổ Tk thật, synthetic data |
| — | `docs/assets/v2/before-settings.png` | CREATED | Ảnh cửa sổ Tk thật, synthetic data | Ảnh cửa sổ Tk thật, synthetic data |
| `docs/13_ai_integration.md` | `docs/developer/ai_integration.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/11_architecture.md` | `docs/developer/architecture.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/14_assessment_workflow.md` | `docs/developer/assessment_workflow.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/12_data_collection.md` | `docs/developer/data_collection.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/07_database_design.md` | `docs/developer/database_design.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/design/data_schema.md` | `docs/developer/design/data_schema.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/design/normalized_snapshot.schema.json` | `docs/developer/design/normalized_snapshot.schema.json` | MOVED | Gom theo chức năng/mục đích tài liệu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `docs/design/snapshot.example.json` | `docs/developer/design/snapshot.example.json` | MOVED | Gom theo chức năng/mục đích tài liệu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `docs/16_developer_guide.md` | `docs/developer/developer_guide.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/evaluation/ai_experiment_template.json` | `docs/developer/evaluation/ai_experiment_template.json` | MOVED | Gom theo chức năng/mục đích tài liệu. | Chỉ đổi đường dẫn; byte nội dung giữ nguyên. |
| `docs/evaluation/rules_validation_matrix.md` | `docs/developer/evaluation/rules_validation_matrix.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/09_manual_test_cases.md` | `docs/developer/manual_test_cases.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/18_source_code_map.md` | `docs/developer/source_code_map.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/08_testing_strategy.md` | `docs/developer/testing_guide.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/phases/phase_0_repository_audit.md` | `docs/phases/phase_0_repository_audit.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/phases/phase_2_architecture_assessment_design.md` | `docs/phases/phase_2_architecture_assessment_design.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/phases/phase_2_v02_revision.md` | `docs/phases/phase_2_v02_revision.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/phases/phase_3_data_collection.md` | `docs/phases/phase_3_data_collection.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/phases/phase_4_import_normalization.md` | `docs/phases/phase_4_import_normalization.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/phases/phase_5_security_rules.md` | `docs/phases/phase_5_security_rules.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/phases/phase_6_ai_api.md` | `docs/phases/phase_6_ai_api.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/phases/phase_7_assessment_database.md` | `docs/phases/phase_7_assessment_database.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/phases/phase_8_gui_integration.md` | `docs/phases/phase_8_gui_integration.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/phases/phase_9_evaluation_reports_documentation.md` | `docs/phases/phase_9_evaluation_reports_documentation.md` | MODIFIED | Lịch sử phase, cập nhật links | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/PROJECT_STATUS.md` | `docs/PROJECT_STATUS.md` | MODIFIED | Tài liệu/hướng dẫn V2 | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/research/04_external_literature_review.md` | `docs/research/04_external_literature_review.md` | MODIFIED | Nghiên cứu/căn cứ, đổi đường dẫn hoặc liên kết | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/research/06_research_traceability_matrix.md` | `docs/research/06_research_traceability_matrix.md` | MODIFIED | Nghiên cứu/căn cứ, đổi đường dẫn hoặc liên kết | Nội dung/liên kết tài liệu, không đổi rule conditions. |
| `docs/10_ai_evaluation.md` | `docs/research/ai_evaluation.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Nghiên cứu/căn cứ, đổi đường dẫn hoặc liên kết. |
| `docs/03_data_collection_capabilities.md` | `docs/research/data_collection_mapping.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Nghiên cứu/căn cứ, đổi đường dẫn hoặc liên kết. |
| `docs/02_project_contributions.md` | `docs/research/project_contributions.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Nghiên cứu/căn cứ, đổi đường dẫn hoặc liên kết. |
| `docs/references.md` | `docs/research/references.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Nghiên cứu/căn cứ, đổi đường dẫn hoặc liên kết. |
| `docs/06_risk_classification_research.md` | `docs/research/risk_classification_research.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Nghiên cứu/căn cứ, đổi đường dẫn hoặc liên kết. |
| `docs/04_security_criteria.md` | `docs/research/security_criteria.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Nghiên cứu/căn cứ, đổi đường dẫn hoặc liên kết. |
| `docs/05_security_rules_catalog.md` | `docs/research/security_rules_catalog.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Nghiên cứu/căn cứ, đổi đường dẫn hoặc liên kết. |
| — | `docs/UPGRADE_REPORT_V2.md` | CREATED | Tài liệu/hướng dẫn V2 | Tài liệu/hướng dẫn V2 |
| — | `docs/user/api_configuration.md` | CREATED | Tài liệu/hướng dẫn V2 | Tài liệu/hướng dẫn V2 |
| — | `docs/user/installation.md` | CREATED | Tài liệu/hướng dẫn V2 | Tài liệu/hướng dẫn V2 |
| `docs/17_known_limitations.md` | `docs/user/troubleshooting.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| `docs/15_user_guide.md` | `docs/user/user_guide.md` | MOVED | Gom theo chức năng/mục đích tài liệu. | Tài liệu/hướng dẫn V2. |
| — | `gui/components.py` | CREATED | Runtime hoặc configuration | Runtime hoặc configuration |
| `gui/main_window.py` | `gui/main_window.py` | MODIFIED | 6 menu routes và style/resize; dùng các trang V2. | Cập nhật implementation theo mô tả, có regression tests. |
| — | `gui/pages/__init__.py` | CREATED | Runtime hoặc configuration | Runtime hoặc configuration |
| — | `gui/pages/assessment.py` | CREATED | Runtime hoặc configuration | Runtime hoặc configuration |
| — | `gui/pages/dashboard.py` | CREATED | Runtime hoặc configuration | Runtime hoặc configuration |
| — | `gui/pages/devices.py` | CREATED | Runtime hoặc configuration | Runtime hoặc configuration |
| — | `gui/pages/history.py` | CREATED | Runtime hoặc configuration | Runtime hoặc configuration |
| — | `gui/pages/scanner.py` | CREATED | Runtime hoặc configuration | Runtime hoặc configuration |
| — | `gui/pages/settings.py` | CREATED | Runtime hoặc configuration | Runtime hoặc configuration |
| `gui/workers.py` | `gui/workers.py` | MODIFIED | Runtime hoặc configuration | Cập nhật tài liệu/import/path. |
| `pytest.ini` | `pytest.ini` | MODIFIED | Thêm src vào test import path. | Cập nhật implementation theo mô tả, có regression tests. |
| `README.md` | `README.md` | MODIFIED | Tài liệu/hướng dẫn V2 | Cập nhật tài liệu/import/path. |
| — | `src/secure_wave/__init__.py` | CREATED | Runtime hoặc configuration | Implementation V2 trong package được gom. |
| `ai/__init__.py` | `src/secure_wave/ai/__init__.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| — | `src/secure_wave/ai/config_import.py` | CREATED | Runtime hoặc configuration | Implementation V2 trong package được gom. |
| `ai/credentials.py` | `src/secure_wave/ai/credentials.py` | MOVED | Protected header storage như API key; không plaintext SQLite. | Có đổi implementation; xem chức năng và tests. |
| `ai/prompt.py` | `src/secure_wave/ai/prompt.py` | MOVED | Plain-English prompt, improvements và JSON code-fence validation; giữ evidence/rule boundaries. | Có đổi implementation; xem chức năng và tests. |
| `ai/provider.py` | `src/secure_wave/ai/provider.py` | MOVED | Hai adapter Chat/Responses, SSE, catalog, URL/origin, diagnostics; không tự retry inference. | Có đổi implementation; xem chức năng và tests. |
| `application/__init__.py` | `src/secure_wave/application/__init__.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| — | `src/secure_wave/application/presentation.py` | CREATED | Runtime hoặc configuration | Implementation V2 trong package được gom. |
| `application/service.py` | `src/secure_wave/application/service.py` | MOVED | Progress stages; AI outcome gắn với cùng assessment. | Có đổi implementation; xem chức năng và tests. |
| `collectors/__init__.py` | `src/secure_wave/collectors/__init__.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `collectors/information_elements.py` | `src/secure_wave/collectors/information_elements.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `collectors/local_devices.py` | `src/secure_wave/collectors/local_devices.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `collectors/native_wifi.py` | `src/secure_wave/collectors/native_wifi.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `collectors/netsh_scanner.py` | `src/secure_wave/collectors/netsh_scanner.py` | MOVED | Interface/band parsing và diagnostics; không khẳng định parserbug lịch sử. | Có đổi implementation; xem chức năng và tests. |
| `collectors/scanner.py` | `src/secure_wave/collectors/scanner.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `collectors/tshark_extractor.py` | `src/secure_wave/collectors/tshark_extractor.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `domain/__init__.py` | `src/secure_wave/domain/__init__.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `domain/models.py` | `src/secure_wave/domain/models.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `importers/__init__.py` | `src/secure_wave/importers/__init__.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `importers/metadata.py` | `src/secure_wave/importers/metadata.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `infrastructure/__init__.py` | `src/secure_wave/infrastructure/__init__.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `infrastructure/processes.py` | `src/secure_wave/infrastructure/processes.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `normalization/__init__.py` | `src/secure_wave/normalization/__init__.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `normalization/evidence.py` | `src/secure_wave/normalization/evidence.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| — | `src/secure_wave/paths.py` | CREATED | Runtime hoặc configuration | Implementation V2 trong package được gom. |
| — | `src/secure_wave/reports/__init__.py` | CREATED | Runtime hoặc configuration | Implementation V2 trong package được gom. |
| `core/edition_reports.py` | `src/secure_wave/reports/security_report.py` | MOVED | Readable PDF và Technical Appendix; giữ compatibility facade. | Có đổi implementation; xem chức năng và tests. |
| `security/__init__.py` | `src/secure_wave/security/__init__.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `security/assessment.py` | `src/secure_wave/security/assessment.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| `security/catalog.py` | `src/secure_wave/security/catalog.py` | MOVED | Gom theo chức năng/mục đích tài liệu. | Runtime hoặc configuration — namespace/import/resource paths; policy giữ nguyên. |
| — | `tests/fixtures/assessment_scenarios.synthetic.json` | CREATED | Test/fixture/import path; không bỏ53tests gốc | Test/fixture/import path; không bỏ53tests gốc |
| `tests/test_additional_cases_v02.py` | `tests/test_additional_cases_v02.py` | MODIFIED | Test/fixture/import path; không bỏ53tests gốc | Cập nhật import và/hoặc bổ sung assertions. |
| `tests/test_ai_v02.py` | `tests/test_ai_v02.py` | MODIFIED | Test/fixture/import path; không bỏ53tests gốc | Cập nhật import và/hoặc bổ sung assertions. |
| — | `tests/test_api_v2.py` | CREATED | Test/fixture/import path; không bỏ53tests gốc | Test/fixture/import path; không bỏ53tests gốc |
| `tests/test_collectors_v02.py` | `tests/test_collectors_v02.py` | MODIFIED | Test/fixture/import path; không bỏ53tests gốc | Cập nhật import và/hoặc bổ sung assertions. |
| `tests/test_edition_repository.py` | `tests/test_edition_repository.py` | MODIFIED | Test/fixture/import path; không bỏ53tests gốc | Cập nhật import và/hoặc bổ sung assertions. |
| `tests/test_evidence_import_v02.py` | `tests/test_evidence_import_v02.py` | MODIFIED | Test/fixture/import path; không bỏ53tests gốc | Cập nhật import và/hoặc bổ sung assertions. |
| `tests/test_reports_v02.py` | `tests/test_reports_v02.py` | MODIFIED | Test/fixture/import path; không bỏ53tests gốc | Cập nhật import và/hoặc bổ sung assertions. |
| `tests/test_rules_v02.py` | `tests/test_rules_v02.py` | MODIFIED | Test/fixture/import path; không bỏ53tests gốc | Cập nhật import và/hoặc bổ sung assertions. |
| `tests/test_tshark_v02.py` | `tests/test_tshark_v02.py` | MODIFIED | Test/fixture/import path; không bỏ53tests gốc | Cập nhật import và/hoặc bổ sung assertions. |
| — | `tests/test_upgrade_persistence_reports.py` | CREATED | Test/fixture/import path; không bỏ53tests gốc | Test/fixture/import path; không bỏ53tests gốc |
| — | `tests/test_upgrade_workflow_ui.py` | CREATED | Test/fixture/import path; không bỏ53tests gốc | Test/fixture/import path; không bỏ53tests gốc |
| `tools/baseline_audit.py` | `tools/baseline_audit.py` | MODIFIED | Developer verification tool/path | Cập nhật tài liệu/import/path. |
| `tools/check_native_wifi.py` | `tools/check_native_wifi.py` | MODIFIED | Developer verification tool/path | Cập nhật tài liệu/import/path. |
| — | `tools/demo_scenario.py` | CREATED | Developer verification tool/path | Developer verification tool/path |
| `tools/fetch_research.py` | `tools/fetch_research.py` | MODIFIED | Developer verification tool/path | Cập nhật tài liệu/import/path. |
| `tools/inspect_references.py` | `tools/inspect_references.py` | MODIFIED | Developer verification tool/path | Cập nhật tài liệu/import/path. |
| `tools/live_assessment_check.py` | `tools/live_assessment_check.py` | MODIFIED | Developer verification tool/path | Cập nhật tài liệu/import/path. |
| `tools/render_reference_pages.py` | `tools/render_reference_pages.py` | MODIFIED | Developer verification tool/path | Cập nhật tài liệu/import/path. |
| `tools/smoke_edition.py` | `tools/smoke_edition.py` | MODIFIED | Developer verification tool/path | Cập nhật tài liệu/import/path. |
| `tools/startup_check.py` | `tools/startup_check.py` | MODIFIED | Developer verification tool/path | Cập nhật tài liệu/import/path. |
| — | `tools/ui_capture.py` | CREATED | Developer verification tool/path | Developer verification tool/path |
| `tools/validate_design.py` | `tools/validate_design.py` | MODIFIED | Developer verification tool/path | Cập nhật tài liệu/import/path. |
| — | `tools/verify_v2.py` | CREATED | Developer verification tool/path | Developer verification tool/path |
