> Báo cáo lịch sử của bản thiết kế v0.1. Thiết kế hiện hành là v0.2-draft; xem [báo cáo điều chỉnh](phase_2_v02_revision.md). Receipt11/11 bên dưới là kết quả lượt trước, không thay cho validationv0.2.

# Phase 2 — Architecture and Assessment Design

## Mục tiêu và sản phẩm

Thiết kế kế thừa cấu trúc repository, không tạo packageapp cạnhapp.py. Đã tạo domain/layer/contracts/workerflow, normalized evidence schema+syntheticexample, migration plan/ERD,12criteria,18rules, so sánh7phương pháp phân loại, đề xuất3severity và maximum-adverse overall có null/unknown riêng.

Tài liệu: `04_security_criteria.md`, `05_security_rules_catalog.md`, `06_risk_classification_research.md`, `07_database_design.md`, `11_architecture.md`, `design/data_schema.md`, `design/normalized_snapshot.schema.json`, `design/snapshot.example.json`; `08/09/10` là testing/AIevaluationprotocol, `18` giúp sinh viên đọc code, `17` công khai giới hạn. Không tạo class/packageplaceholder hoặc risk engine giả.

## Research và quyết định

WFA v4.0 cho Only/Transition/Compatibility và RSNoverride, RFC-8110 cho OWE; NIST-153 cho configuration/isolation/lifecycle; Microsoft cho asyncIE/permissions; NIST-30 cho likelihood/impact/qualitative và uncertainty; NIST-AI/OWASP cho confabulation/privacy/injection. Reference/section của mỗi criterion/rule đã ghi; severity3bins là **thiết kế nhóm**, không tuyên bố NIST standard. Unsupported profiles/fields→UNKNOWN, manual reported→provisional.

## Kiến trúc và luồng

GUI nhận thao tác→applicationworker→collector/import/manual→normalization/evidence/resolution→offline rules→previewconfirm optionalAI→responsevalidation→save immutable SQLite snapshot→UI/report. Models/domain không phụ thuộcTk; reports đọc snapshot; APIkey securestore/session, khôngDB. Mermaid sequence ở11 và ERD ở07 giải thích modules/data dependencies cụ thể.

## Kiểm thử

Đã chạy `.venv-phase0\Scripts\python.exe -X utf8 tools\validate_design.py`: **11 passed, 0 failed**. Kiểm tra schema/example, null/known/false, BSSID, scope, thuộc tính không nhận diện, timestamp, links và catalog IDs. Kết quả: [phase_2_validation_results.json](phase_2_validation_results.json). Đây là kiểm tra hợp đồng thiết kế, không phải Security Rules tests hoặc API success. Baseline 53/53 và GUI smoke đã đạt Phase 0; chưa migration/engine/scanner mới.

Thêm `tools/validate_design.py`, dependencies audit cho schema/render và thông báo ở đầu README để phân biệt runtime legacy với thiết kế AI Edition. Kiểm tra cú pháp helpers bằng compileall và Git diff để xác nhận source/test/DB schema gốc không đổi. Không xóa file nào.

## Kiểm tra thủ công

Mở catalog04/05 so điều kiện/expectedcase với sources; review06 bằng ví dụ Open/OWE/WPA2missingPMF/Transition/Unsupportedoverride; review schema thấy missingnull≠false; reviewDB đảm bảo snapshotgiữhistories. Danh sáchWindowsmanualcases ở09, AIrubric trước thực nghiệm ở10. Gitdiff phải không có sửa source/test/schemalegacy hoặc copyrightedPDF.

## Checkpoint bắt buộc và bước tiếp

Người dùng cần duyệt **criteria/rules**, phương pháp/3mức và max-adverseaggregation/nullbehavior, kiến trúc/evidence/DBmigration/AIboundary. Điều này xuất phát trực tiếp từ mục17 và Phase2 trong masterprompt, không phải hạn chế của skill. Chưa triển khai classificationpolicy chính thức, Phase3–9 chưa bắt đầu. Khi được xác nhận, tiếp tục Phase3, ưu tiên Netshpureparser/Nativeasync/RSN rồi authorizeddevices và dependencyerrors.
