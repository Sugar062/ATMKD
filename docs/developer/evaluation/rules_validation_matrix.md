# Ma trận kiểm chứng rules

Expected outcomes lấy từ catalog đã duyệt, không lấy output engine làm đáp án. Actual results là pytest assertions trong test receipt cuối. Mọi input ở các tests dưới đây là synthetic, không phải quét thật.

| Case | Input và expected | Test thực thi / kết quả |
|---|---|---|
| T01–T05 | Open HIGH; OWE không adverse; WEP/WPA1 legacy HIGH; fullWPA2 modern không adverse | test_rules_v02.test_prioritized_protocol_cases: PASS |
| T03/T04b | PROT/ENC nhiều FAIL cùng legacy_link chỉ1nhóm; ENC002 không FAIL | test_dedup_and_no_score: PASS |
| T05b/c | WPA2 PMF0/0 hoặc1/0 hợp lệ, hardening không risk | test_wpa2_hardening_no_risk: PASS |
| T06–T08 | WPA3Only1/1 PASS;1/0 FAIL; Transition1/0 PASS,0/0 FAIL,1/1 UNKNOWN; invalid0/1 UNKNOWN | test_pmf_modes: PASS |
| T09/T22 | Missing security không tự LOW; observation-only chưa đủ requirement | prioritized_protocol_cases(None); test_observation_only_does_not_establish_assessable_security: PASS |
| T10 | WPS advertisement khác PIN; PINtrue FAILMEDIUM, falsePASS, missingUNKNOWN | test_wps_observation_not_pin: PASS |
| T11 | Unique=false MEDIUM; min8/avoidcommonfalse LOW; cả3đạt PASS | test_declared_password_policy: PASS |
| T12/T23 | Shared adminHIGH; HTTPLOW; HTTPS/webdisabled phù hợpPASS; missingUNKNOWN; reportedprovisional | test_admin_cases; test_independent_failure_survives_conflict: PASS |
| T13–T15 | Pendingupdate/endedsupport, guest/isolation/WAN policy; version-onlyUNKNOWN | test_advanced_rule_conditions: PASS |
| T16 | TLS-EAP validation/trustfalse HIGH; cả2truePASS; beacon không suy clientconfig | test_enterprise_client_policy: PASS |
| T17/T18 | MultipleBSSID cùngSSID và hiddenSSID giữ target riêng | test_netsh_multiple_hidden_unicode_and_unknown_locale: PASS |
| T19 | PMF conflict + độc lập TKIPknown: PMF UNKNOWN, legacyHIGH vẫn giữ | test_independent_failure_survives_conflict: PASS |
| T20 | UnknownAKM/rawunsupported không tự WPA3Only, truncatedRSN không PASS | test_rsn_modes; test_truncated_rsn; invalid IE test: PASS |
| T24 | Snapshot/version cũ không bị thay khi SaveIDcùng kháccontent | test_additive_migration_backup_immutable_snapshots: PASS |
| T25 | InventedIDs/ruleconflict/categoryconflict bịreject | test_invalid_response; test_invented_id_in_prose_and_wrong_finding_category: PASS |

T21 về RSSI/channel/devicecount: các giá trị hiệu năng không đi vào security evidence allowlist và không được rules truy cập; không dùng nhiều thiết bị/hiddenSSID làm severity. Đây là kiểm tra ranh giới thiết kế, không kết quả benchmark hiệu năng.

Sửa oracle hợp lý khi triển khai: T19 bản draft nói WEPprotocol cùng PMFUNKNOWN; khi protocolWEP đã chắc, PMF không applicable. Fixture được làm rõ thành WPA2+TKIPknown và PMFconflict để kiểm tra đúng independent issue, không thay chính sách.

Hardware22BSSID được đánh giá/save/reopen riêng trong tools/live_assessment_check.py. Không có router ground truth cho mọiAP, nên không dùng kết quả này để ước lượng accuracy.
