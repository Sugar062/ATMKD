# SQLite thực tế — migration AI Edition

Giữ nguyên7bảng upstream. Bảng ai_* dùng chung data/secure_wave.db, tránh va chạm. Evidence/findings/resolutions/versions nằm snapshot/resultJSON để đơn giản, không ép adminfields NOTNULL.

| Bảng | Key và nội dung |
|---|---|
| ai_schema_migrations | version PK, applied_at; migration1 additive |
| ai_scan_sessions | scan_id PK, created_at, result_json gồm AP/metadata/freshness/interfaces |
| ai_assessments | assessment_id PK, time/BSSID/SSID/mode/risk nullable, snapshot_json/result_json |
| ai_explanations | analysis_id PK, assessment_id FK cascade, time, analysis_json với provider/model/prompt/hash/usage hoặc failure |
| ai_settings | name PK, value_json chỉ ProviderSettings metadata, không key |
| ai_device_inventories | inventory_id PK, BSSID/time/inventory JSON; context riêng |

```mermaid
erDiagram
 ai_assessments ||--o{ ai_explanations : explains
 ai_assessments {
  text assessment_id PK
  text bssid
  text mode
  text risk
  text snapshot_json
  text result_json
 }
 ai_explanations {
  text analysis_id PK
  text assessment_id FK
  text analysis_json
 }
 ai_scan_sessions {
  text scan_id PK
  text result_json
 }
 ai_device_inventories {
  text inventory_id PK
  text bssid
  text inventory_json
 }
```

Index ai_assessments_target_time hỗ trợ target history. Mỗi connection bật FK, timeout15s; SQL parameterized, context commit/rollback/close. Migration BEGIN IMMEDIATE, DDL và versionrow cùng transaction. Trước thay đổi DB đã có dữ liệu, sqlite backup API tạo .before-ai-edition.db, không ghi đè backup cũ.

SaveAssessment validate snapshot/target/18ruleIDs/evidenceRefs; cùngID/cùngcontent idempotent, kháccontent bị từ chối. Snapshot lưu schema/basis/time/verification/resolution; result lưu criterion/risk versions/status/groups/counts/completeness. AI riêng lưu prompt/provider/model/hash. Khi đọc snapshot validate lại và đối chiếuID; không tuyên bố hash là chữ ký chống sửa độc hại.

Không SQL FK giả cho evidence IDs bên trong JSON. Không dùng dữ liệu mới đổi lịch sử cũ. Bản thiết kế nhiều bảng evidence/targets được thu gọn theo yêu cầu tránh overengineering; vẫn giữ versioned migration và history tự chứa.

tests/test_edition_repository.py kiểm tra migration giữuserdata, backup/idempotence, immutability/cascade/invalid refs/offlineworkflow. DB gốc chưa được migrate trong kiểm thử; smoke/live dùng DB riêng. Chạy app sẽ backup/migrate DB cấu hình.
