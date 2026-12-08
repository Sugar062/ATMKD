# Luồng đánh giá

1. Quét và chọn BSSID hoặc tạo Manual target. CùngSSID khácBSSID là target riêng.
2. Quick chạy9rules từ scan. Advanced chạy18rules với form/import tùy chọn; thiếu admin không chặn đánh giá.
3. `normalization/evidence.py` validate field/type/time/target/ID, giữ observed/reported và verification. Unknown không thànhFalse. Conflict giữ mọi nguồn; chọn evidence kèm reason để resolve.
4. `security/assessment.py` xét scope/applicability/conditions, tạo status/evidence/reference IDs. Một known independent violation có thể FAIL dù field khác thiếu; conflict chỉ chặn field liên quan.
5. Chỉ requirement FAIL có LOW/MEDIUM/HIGH. Protocol/cipher legacy gộp legacy_link; lấy maxseverity trong nhóm rồi giữa nhóm. Hardening/observation không tăngrisk. Min12 và severity là project policy đã duyệt.
6. Không adverse findings và có requirement đã đánh giá: **No Risk Findings Detected**, risk=null. Chưa có đủ requirement để đánh giá: **Insufficient Evidence**, risk=null. Không applicable checks: trạng thái riêng. Counts/missing/conflict/completeness tách risk; PASS không chứng nhận an toàn tuyệt đối.
7. `application/service.py` lưu snapshot/result/version bất biến. Form/context đổi tạo snapshot mới và bỏ working result; history không đổi. AI cần previewconfirmed, outcome lưu riêng.
8. Report đọc saved bundle; không scan/gọiAI khi export.

Phạm vi là cấu hình dựa evidence, không IDS, không kiểm tra password thật hoặc chứng minh mạng không bị tấn công. Native/Netsh có thể thiếu dữ liệu hoặc cache; đọc limitations trước khi diễn giải.
