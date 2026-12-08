> Hiện trạng thực thi: Phase2 đã duyệt, Phase3–9 đã triển khai; đọc PROJECT_STATUS.md và docs15–18 để biết hành vi thực tế. Phần mô tả kế hoạch phía dưới được giữ để truy vết.

# Secure Wave Analyzer — AI Edition

Đồ án: xây dựng công cụ AI phân tích và đánh giá mức độ an toàn cấu hình Wi-Fi, phát triển tiếp repository MIT của Stipenlufi. Windows, laptop/card Wi-Fi tích hợp, Python, Tkinter/ttk English, SQLite; tài liệu cho sinh viên bằng tiếng Việt.

Ứng dụng mục tiêu quan sát AP xung quanh, chọn BSSID, bổ sung/import evidence, chạy rules offline và tùy chọn AI giải thích. Kết quả là đánh giá cấu hình trong phạm vi bằng chứng, không chứng nhận an toàn tuyệt đối hoặc xác nhận mạng không bị tấn công. Không training/fine-tuning, IDS/IPS, attack detection, cracking/injection/exploit, thu mật khẩu hoặc EXE.

## Đọc theo mục đích

- Hiểu mã có sẵn: [repository analysis](01_repository_analysis.md), [source code map](../developer/source_code_map.md).
- Hiểu căn cứ: [references](../research/references.md), [research traceability](../research/06_research_traceability_matrix.md), các review ở `research/`.
- Xem đề xuất chờ duyệt: [criteria](../research/security_criteria.md), [rules](../research/security_rules_catalog.md), [risk policy](../research/risk_classification_research.md), [architecture](../developer/architecture.md), [database](../developer/database_design.md).
- Xem tiến độ và cách kiểm thử: [PROJECT_STATUS](../PROJECT_STATUS.md), [baseline audit](../phases/phase_0_repository_audit.md), [testing strategy](../developer/testing_guide.md).

Các tài liệu Phase 2 là thiết kế; không được trình bày như Native API, AI hoặc rules mới đã chạy. Mã gốc vẫn giữ hành vi legacy cho tới khi người dùng duyệt checkpoint và các phase tiếp theo được triển khai/kiểm chứng.

## Bản thiết kế hiện hành v0.2-draft

Quick Assessment dùng dữ liệu scan và 9 rule Q; Advanced Assessment bổ sung manual/import tùy chọn và xét tối đa18rules. Giữ12criteria; tách requirement/hardening/observation, nhóm legacy tránh tính trùng; không mặc định LOW khi dữ liệu thiếu. Đây vẫn là tài liệu chờ checkpoint, chưa phải runtime AI Edition.

[Báo cáo điều chỉnh](../phases/phase_2_v02_revision.md) trình bày các thay đổi và giới hạn; [PROJECT_STATUS](../PROJECT_STATUS.md) ghi kết quả kiểm tra và những quyết định cần người dùng duyệt.
