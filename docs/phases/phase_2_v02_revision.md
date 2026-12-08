# Phase 2 — Điều chỉnh v0.2-draft

## Objective và summary

Theo phản hồi người dùng, thu gọn thiết kế cho đồ án Windows/card Wi-Fi tích hợp. Giữ12criteria/18RuleID; không triển khai Phase3–9. Runtime và schemaSQLite/test gốc không đổi. v0.1 được giữ trong bản sao local `.local/revisions/before-v02-20261207-160332/`; báo cáo phase cũ là lịch sử, tài liệu04/05/06 hiện hành v0.2.

## Những thay đổi và lý do

| Nội dung | v0.2 | Lý do |
|---|---|---|
| Scope | Quick9Q; Advanced18rule với manual/import tùy chọn | Chạy được từ scan và dữ liệu từng phần, không ép form quản trị |
| Trùng lặp | PROT/legacyENC cùng `legacy_link`; ENC-002 chỉ positive; MODE không thêm lỗi lên WEP/WPA1 | Không tính nhiều lần hoặc lặp cảnh báo cùng vấn đề |
| Hardening | WPA2 validPMF PASS+gợi ý, severity=null | Cấu hình hợp lệ khác vi phạm yêu cầu/policy |
| Password/admin | Ba policy flags minlength/unique/common; default admin + local webHTTPS/HTTP | Có thể khai báo/kiểm tra thực tế, không thu password/TLS audit |
| Status | Scope/applicability/evidence/condition; knownbad đủ FAIL, PASS cần đủ mọi điều kiện; missing/conflict độc lập | Tránh PASS/N/A/LOW giả; reported vẫn đánh giá được |
| Risk | Ba mức, nhóm issue rồi severity cao nhất; null khi chưa có adverse findings/không đủ evidence | Dễ giải thích, không trọng số hoặc0–100 |
| Evidence/DB | observed/reported + verified marker, resolutionJSON trong snapshot | Không trust scoring/phê duyệt đa vai trò/bảng riêng cho conflict |
| AI | Overall, impacts, conditional relations, context, priority và missing | Tăng giá trị giải thích nhưng không sửa rule/risk hoặc bịa evidence |
| Tests/architecture | Pytestfixtures/parametrizedcases, dataclasses/modules; AItrial10–12case | Không framework/causal graph/Enterprise compliance subsystem |

Min12, local HTTP→LOW, các severity và nhóm issue là **policy dự án đề xuất**, không trích như yêu cầu WPA/NIST. Unsupported Compatibility/override/profile mới vẫn UNKNOWN, không tuyên bố hỗ trợ đầy đủ.

## Research summary

Rà WFA-WPA3-V4 v4.0 §2.2/2.3 (PMFOnly/Transition) và §6.1 PDF24 (server validation của WPA3STA dùng TLS-basedEAP). Đối chiếu NIST-30 qualitative/uncertainty, NIST-153 configuration/scope và course sections đã review. Thêm ASUS-ADMIN-V02 FAQ1039292 updated08/06/2026, General2/3/7 và Advanced1/2, chỉ là hướng dẫn vendor về credential/firmware/HTTPS/WANrestriction. Không kế thừa bypass certwarning/IDS/compositionmandate.

BrowserHTTP400; FTC404, ACSCtimeout, OpenWrtbotchallenge được ghi vào receipts, không dùng nội dung chưa đọc. WFA/Microsoft hash trùng snapshottrước; không claim đọc fullIEEE hay mọi nguồn. Sửa lỗi mã hóa UTF-8 trong phần tài liệu cập nhật và catalogue/references để giữ tiếng Việt đọc được.

## Changed files

Chỉnh04criteria,05rules,06risk,03capabilities/mapping; 07database,11architecture,designschema/example/data_schema; 08testing,09manualcases,10AIevaluation; research04review/06matrix/referencecatalog và references.md; PROJECT_STATUS, overview, implementationplan, limitations/sourcecodemap liên quan. Thêm source manifest/accessreceipts v0.2, báo cáo này và validationreceipt v0.2. Chỉnh `tools/validate_design.py` kiểm hợp đồng mode/basis/catalog, không thêm rule-engine code. Danh sách cụ thể máy đọc ở [change inventory](phase_2_v02_changed_files.json). Không xóa module/test gốc, không cài công cụ hệ thống.

## Architecture và execution flow

Các layer là trách nhiệm logic, không ép một class/package mỗi layer. Collectors trả observations; normalization giữ source/time/unknown/conflicts; registry/rules thuần Python; grouping lấy maxseverity; applicationservice điều phối; DB lưu snapshotJSON; GUI queue/after; AIoptional nhận payload đã minimize/preview.

```mermaid
flowchart TD
  S[Selected BSSID] --> M{Mode}
  M -->|Quick| Q[Scan metadata: 9 Q rules]
  M -->|Advanced| A[Scan plus optional manual/import: 18 rules]
  Q --> E[Normalize and retain unknown/conflicting evidence]
  A --> E
  E --> R[Rules: requirement / hardening / observation]
  R --> G[Group adverse issues and select highest severity]
  G --> O[Findings, nullable risk, completeness]
  O --> P[Optional redacted AI preview and confirmation]
  P --> I[AI explains context, relationships and priorities]
  O --> D[SQLite snapshot / UI / report]
  I --> D
```

Đây là workflow thiết kế, chưa là backend đã chạy. Localdevices nằm thao tác riêng có quyền/scope, không nằm luồng tự động trên.

## Testing results

Lệnh `.venv-phase0\Scripts\python.exe -X utf8 tools\validate_design.py`: **20 passed /0 failed**, schema/types/modes/basis/IDmapping/local links. `compileall` helper và `git diff --check` đạt; Git diff nguồn runtime/test/schema gốc không thay đổi. Validation tài liệu không là kiểm chứng securityengine hoặcAPI. Baseline53/53, hardwareNetsh54 là kết quả audit trước, chưa scan/API lại.

Kiểm tra thủ công cho sinh viên: mở04/05 xác nhận12criteria/18IDs, count9Q/9A, so T03 legacydedup và T05b/c WPA2PMFhardening, T11minpolicy/T12management, T23reported+missing. Kiểm tra06 nullkhôngLOW và completeness độc lập; mở03mapping; xem schema Quick không administration, Advanced có thể thiếu fields; đối chiếu sources ởreferences.

## Blockers, limitations và checkpoint

Không blocker cho sửa tài liệu. Chưa có hardwareNative/Scapy/TShark/Nmap/AIrealtests hoặc engine mới. Giá trị min12/severity chưa calibration, luôn gắn nhãn policy. Người dùng cần duyệt v0.2 criteria/rules, Quick/Advanced,3mức/groupmax/null và policy password/admin trước Phase3. Dừng theo yêu cầu rõ ràng của người dùng, không cần thêm approvalflow ngoài checkpoint này.
