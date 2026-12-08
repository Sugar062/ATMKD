# Normalized schema và evidence — đã triển khai

[JSON Schema](normalized_snapshot.schema.json) và [mẫu synthetic](snapshot.example.json) dùng wire schema_version=0.2-draft để tương thích ví dụ. Thiết kế đã được duyệt; runtime semantic validator ở normalization/evidence.py. Criteria/risk versions là0.2-approved và0.2-approved-medium.

## Phạm vi và nguồn

Quick chỉ configuration và automatically_observed/observed evidence. Advanced thêm administration với form/import tùy chọn. Ngoài scope → NOT_ASSESSED; thiếu điều kiện áp dụng → UNKNOWN. Local inventory là action riêng cần permission/exactBSSID, không trộn vào security evidence.

source_type=automatically_observed/manually_provided/imported; information_basis=observed/reported; verification_status=unverified/verified/rejected. Import capture có thể observed, import cấu hình reported. File import không được tự xác minh; form Verified phải có note. Không trust score hoặc workflow nhiều vai trò.

Known cần normalized value khácnull; Unknown/not_observed/not_applicable giữnull. False là boolean đã biết riêng biệt. Không nhận password/key. Target observed cần BSSID/interface; cùngSSID khácBSSID giữ riêng.

## Tên field thực tế

| Nhóm | Canonical fields |
|---|---|
| Radio security | protocol, cipher_summary, pairwise_ciphers, group_cipher, akm_suites, cipher_suites_complete, pmf_capable, pmf_required, wps_advertised |
| Conservative parsing flags | wpa1_offered, legacy_cipher_offered, security_ie_invalid |
| Policy | require_wpa3_only; scope.usage_context=unknown/home/public/small_office |
| WPS router | wps_supported, wps_pin_enabled |
| Password policy | password_type, password_unique_nondefault, password_min_length, password_avoids_common |
| Admin | management_in_scope, admin_shared_factory_credentials, admin_web_enabled, admin_transport |
| Maintenance | router_model, firmware_version, firmware_status_source, firmware_supported, security_updates_current, security_update_pending |
| Isolation | guest_enabled, guest_isolation, client_isolation_required, client_isolation_enabled |
| WAN | wan_admin_supported, wan_admin_enabled, wan_admin_needed, wan_admin_source_restricted |
| Enterprise client | eap_method, enterprise_server_validation, enterprise_trust_restricted |

Boolean/list/integer/enum allowlists nằm normalization/evidence.py. Suite lists phân cáchsemicolon trong form/CSV. Unknown suites giữ UNKNOWN hoặc selectorhex có giới hạn, không suy thànhmodern. Numeric password_min_length là minimum của policy khai báo, không độdài mật khẩu thật.

## Validation, merge và history

Validate JSONSchema rồi target/unique IDs/types/timezone/no future timestamp/resolution memberships. Timestamp quan sát giữ nguyên; evidence hơn24h có reminder, không có expiry tự đặt hoặc tự đổi risk. Thời gian này là nhắc project, không tiêu chuẩn Wi-Fi.

Merge chỉ cùng target; import cần BSSID/time/previewconfirm. Nguồn khác giá trị tạo conflict; không tự chọn nguồnverified hoặc tool nào làm truth. Resolve chọn agreeing known evidence kèm reason/time, giữ mọi candidate. Thêm evidence vào field làm resolution cũ của field mất hiệu lực. Dữ liệu khác thời điểm có thể phản ánh thay đổi; sinh viên cần kiểm tra thời gian trước resolve, không mặc định là attack.

Snapshot mới khi thay evidence/mode/context; assessment lưu tự chứa snapshot/results/versions. Compare không đánh giá lại lịch sử. Admin thiếu vẫn lưu và chạy Advanced. JSONschema không thay semanticvalidator và không là cơ chế chống sửa độc hại.

AI payload dựng riêng, bỏ định danh/raw/notes/routerstrings/PCAP/secrets, chỉ preview chính xác rồi confirm. Không gửi snapshot thô.
