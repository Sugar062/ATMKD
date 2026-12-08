> CheckpointPhase2 đã được thông qua; Phase3–9 đã triển khai theo thứ tự. Đây là kế hoạch lịch sử; trạng thái hiện hành ở PROJECT_STATUS.md và các báo cáo Phase3–9.

# Kế hoạch triển khai có điều kiện

## Nguyên tắc kế thừa

Giữ `app.py`, `gui/`, `core/`, `database/`, `utils/`, `config/`; không tạo package `app/` cạnh `app.py`. Tách dần workflow khỏi GUI, duy trì adapter chuyển đổi NetworkRecord trong thời gian migration. Chỉ tạo module khi phase tương ứng dùng đến. Không sửa scoring trước nghiên cứu/checkpoint; dữ liệu cũ phải mang nhãn legacy.

| Phase | Sản phẩm cần làm thật | Điều kiện hoàn tất |
|---|---|---|
| 0 Audit | Phân tích, inventory/hash, baseline và plan | 53 baseline tests và GUI smoke được ghi nhận; không scan LAN |
| 1 Research | Đọc nguồn local + official/scientific, tools/capability/traceability/gaps | Phân biệt đã đọc, giới hạn truy cập, cũ/mâu thuẫn; không nguồn giả |
| 2 Design | Domain/evidence/schema/ERD, criteria/rules và các phương án risk | Có đề xuất cụ thể để người dùng duyệt; **dừng checkpoint** |
| 3 Collection | Netsh pure parser, Native API async notification/timeout/bounds, interface capability; Scapy và optional Nmap | Parser fixtures, malformed IE, denied/timeout mocks; Windows manual checks; device scan cần scope/consent |
| 4 Import | Bounded CSV/JSON, TShark offline PCAP metadata; preview/map/target/time; manual/evidence/conflicts | Không execute input, không mặc định missing=false, cùng target mới merge |
| 5 Rules | Criteria registry/rules đã duyệt, statuses, findings/evidence refs, versioned policy | Expected outcomes lấy từ catalog, offline hoạt động |
| 6 AI | Provider interface, OpenAI-compatible adapter, settings, Credential Manager/session key, preview, strict validator | Mock lỗi/IDs/prompt injection; API thật chỉ khi có cấu hình và xác nhận payload |
| 7 Assessment/DB | Service orchestration, migration backup/transaction, immutable snapshots/history/comparison | Reopen DB, migration rollback, snapshot invariance/integration |
| 8 GUI | Kế thừa pages, bổ sung import/manual/assessment/settings; queue + after, busy/error/cancel | Mọi thao tác có service thật; scan/API/subprocess dài không ở main thread |
| 9 Evaluation | Báo cáo PDF/CSV/JSON, Windows manual tests, AI rubric/experiments, guides/limitations | Ghi rõ thực nghiệm thật/mocks; không tuyên bố AI tăng accuracy khi chưa có số liệu |

## Thứ tự kỹ thuật và giải thích cho sinh viên

Định danh target theo BSSID + interface + observation; không dùng SSID làm khóa duy nhất. Evidence giữ cả raw/normalized/source/time/availability/verification. Rules nhận snapshot đã validate; AI giải thích snapshot và findings, không sửa deterministic result. SQLite lưu version và snapshot cho lịch sử; report đọc chính snapshot đó.

Các bài kiểm thử mới gắn với từng phase, không sửa/xóa baseline để hợp thức hóa policy mới. Những test cũ ràng buộc 0–100 sẽ được phân loại legacy khi chuyển policy đã xác nhận.

## Điều kiện cần trước Phase 3

Người dùng xác nhận bộ tiêu chí, phương pháp/số mức rủi ro và chính sách tổng hợp, kiến trúc quan trọng ở cuối Phase 2. Cài Npcap/TShark/Nmap không thuộc quyền tự cài công cụ hệ thống. Không có các công cụ tùy chọn không được làm mất scan cơ bản/rules offline.

## Điều chỉnh v0.2-draft, chờ checkpoint

Phase5/8 triển khai Quick9rules và Advanced18rules với form quản trị tùy chọn; giữ12criteria/18IDs. Requirement/hardening/observation và legacy_link tránh tính trùng, max severity không cộng điểm. Native/Netsh ưu tiên card tích hợp; TShark offline và Scapy/Nmap context có consent; unsupported mode→UNKNOWN.

Các tầng là trách nhiệm logic bằng hàm/module/dataclass đơn giản; không DSL/framework/causal graph. Resolution JSON trong snapshot, verification flag có ghi chú. AI giải thích tổng thể/context/relations/priority/missing, không tự tạo finding hoặc đổi risk. Phase3–9 chưa bắt đầu trước khi xác nhận v0.2.
