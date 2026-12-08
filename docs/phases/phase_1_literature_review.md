# Phase 1 — Literature Review and Security Research

## Mục tiêu, nghiên cứu và kết quả

Đã nghiên cứu phần liên quan của chín tài liệu môn học; đọc đủ survey9 trang và CNS44 trang (text+render từng trang, phóng lớn UML/output). Thực hiện tìm kiếm/đối chiếu bên ngoài qua official docs, publisher/author PDFs, Crossref DOI và query từ khóa. Catalog45 entries bao gồm cả URL lỗi/metadata-only để không che giới hạn; **không nói 45 tài liệu đã đọc toàn bộ**.

Sản phẩm: `research/01`…`07`, `references.md` và JSON catalog/access receipts, `02_project_contributions.md`, `03_data_collection_capabilities.md`. Các kết luận quan trọng đã map đến reference/section, tách quyết định nhóm khỏi chuẩn. Không tạo nguồn/DOI hoặc kết quả AI giả.

## Quyết định thiết kế rút ra

Native+Netsh không đòi monitor cho cơ bản; IE/capture cho chi tiết; router policy cần manual. Chỉ đánh giá scope cấu hình; unknown/conflict không risk factor. OWE không plaintext; WPA3 phải mode/profile-aware (Only/Transition/Compatibility/RSN override). WPS advertised không chứng minh PIN enabled. Device inventory không attack detection. Scoring chính thức vẫn chưa triển khai.

## Kiểm chứng và giới hạn

Lệnh: `tools/inspect_references.py`, `tools/render_reference_pages.py`, `tools/fetch_research.py` với hai manifests; local content inspection theo section và Git diff check. ZIP9 PDFs khớp hash; survey DOI đối chiếu Crossref. Netsh-only live probe đọc54 records; không scan LAN. Không thêm unit test cho văn bản nghiên cứu. Kết quả runtime baseline vẫn53/53, không có thay đổi app.

Browser tool HTTP400; NIST landing403 nhưng LegacyPDF đọc được; CISA403/ACSC timeout/full IEEE standard chưa đọc. Không cần dừng vì đã có WFA v4.0/RFC/NIST/Microsoft và source code để thiết kế cơ sở có giới hạn. Chưa có calibrated model/AI experimental data. Các điểm này nằm research gaps, không được lấp bằng suy luận AI.

## Files và kiến trúc

Thêm các tài liệu nêu trên; thêm research fetch/render helpers, source manifests/catalog/receipts. Không sửa module nghiệp vụ, GUI, DB hay test; không xóa file gốc. `tools/` là audit/research infrastructure, không là tầng quét của app. `.local/` giữ text/PDF/image/receipt nháp ngoài Git. Chưa có workflow AI hoặc external network-data upload.

```mermaid
flowchart LR
  A[Course and supplied papers] --> C[Source review and limitations]
  B[Official docs and scientific papers] --> C
  C --> D[Traceability and capabilities]
  D --> E[Draft criteria and architecture]
  E --> F[Phase 2 approval checkpoint]
```

## Tự kiểm tra và bước tiếp

Sinh viên mở PDF theo đúng PDF-page/section trong review, đối chiếu claim với references, kiểm tra JSON receipt SHA/status và phân biệt full-text-accessible với reviewed. Không dùng report CNS/survey như tiêu chuẩn. Kiểm tra source unresolved trước khi nâng thành rule. Tiếp tục Phase2 thiết kế và trình người dùng duyệt criteria/risk/architecture; không bước sang implementation policy trước khi xác nhận.
