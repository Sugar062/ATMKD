# Khoảng trống, mâu thuẫn và giới hạn nghiên cứu

## Khoảng trống của nền tảng

Baseline có workflow GUI và dữ liệu thực, nhưng không provenance/criteria version/AI/missing/conflict model; scoring không có calibration. Thiếu Native API và RSN parser, Windows locale/parser errors chưa được test. Thiết bị bị gán bằng SSID fallback và /24 đoán có thể sai interface; context inventory bị trộn vào risk.

## Khoảng trống đồ án có thể giải quyết

1. Nối metadata từ Native/Netsh/import/manual bằng evidence IDs, target/time/verification; hiển thị cả mâu thuẫn và dữ liệu chưa biết.
2. Rules có reference/điều kiện/missing behavior/expected tests, hoạt động offline; versioned immutable assessment snapshots.
3. AI giải thích theo evidence/rules, có preview/redaction/validation và đối chiếu giá trị bằng rubric người đánh giá. Đây là giả thuyết lợi ích, chưa là kết quả accuracy.
4. Workflow Windows có capability/fallback rõ ràng, phân biệt AP được chọn/connection hiện tại/local LAN; không bắt mua adapter hoặc bật monitor mode để dùng chức năng cơ bản.

## Vấn đề chưa được giải quyết hoàn toàn

- Full IEEE 802.11-2024 chưa truy cập; không có quyền tuyên bố đã kiểm chứng mọi clause/IE mới. WFA v4.0/RSN overriding cần hỗ trợ theo capability, unknown profiles giữ nguyên và không FAIL giả.
- CISA HTTP403; ACSC timeout; NIST landing403 nhưng bản PDF Legacy truy cập được. Trạng thái cập nhật/withdrawal NIST-97 chưa xác minh từ landing; chỉ dùng lịch sử và đối chiếu WFA hiện hành.
- Survey 2022 thiếu phương pháp định lượng và có references sai; CNS thiếu references, test actual metrics và có UML lệch code. Không dùng để gán severity một mình.
- BSSID có thể bị giả mạo; metadata quảng bá không là chứng thực cấu hình vật lý. Bản ghi 54 BSSID qua Netsh chưa đối chiếu từng trường với router/capture/native.
- Không có benchmark chính thức biến một vài fields beacon thành xác suất “an toàn”. Ba mức proposed là policy của nhóm, không là NIST/WFA risk certification.
- Không thể kiểm chứng password thật, default credentials, firmware update, isolation, remote administration hoặc toàn bộ Enterprise từ quét xung quanh. Manual config không mặc nhiên verified; verification cần ghi nguồn/phương pháp và người xác nhận.
- Chưa thử NativeAPI/Scapy/Nmap/TShark live, API provider thật hoặc AI cost/latency/usefulness. Không có kết quả giả để lấp chỗ trống.

Không tuyên bố tính mới học thuật; đóng góp dự kiến là tích hợp, evidence quality và khả năng giải thích/kiểm thử. Điều kiện sang Phase3: người dùng duyệt design/risk ở checkpoint, sau đó kiểm chứng lần lượt từng tính năng.
