Thông qua checkpoint Phase 2 ngày 07/12/2026: 12 criteria, 18 rules, Quick9/Advanced18, LOW/MEDIUM/HIGH. Severity và ngưỡng là policy dự án; đã được phép triển khai.

# Security Rules Catalog — v0.2-approved

**Giữ 18 Rule ID; engine đã triển khai trong security/assessment.py.** Đồng bộ [12 tiêu chí](security_criteria.md), [risk policy](risk_classification_research.md), [mapping](data_collection_mapping.md). Q = Quick + Advanced (9 rule); A = chỉ Advanced (9 rule). Không bắt điền đủ thông tin quản trị để chạy Advanced.

## Hợp đồng chung

Kết quả có rule_id, criterion_id, status, finding_type, title/explanation/recommendation, evidence_ids/reference_ids, basis observed/reported và verification. Severity chỉ có ở **FAIL của requirement**; hardening/observation severity=null. Missing/conflicting fields hiển thị riêng.

PASS cần đủ mọi điều kiện áp dụng; FAIL cần ít nhất một vi phạm độc lập đã biết; UNKNOWN khi applicability/evidence cần chưa biết/invalid/conflicting; NOT_APPLICABLE (N/A) cần lý do cấu hình/context không thuộc rule; NOT_ASSESSED cho ngoài chế độ/scope. Conflict chặn kết luận phụ thuộc field đó, không xóa vi phạm độc lập ở field khác. Reported đủ điều kiện vẫn có finding dựa trên khai báo; không buộc verified mới đánh giá được.

B = cơ chế/yêu cầu trong nguồn, P = policy dự án, H = hardening. **Mọi severity là P**, không label NIST/WFA/CVSS. Versions: WFA-WPA3-V4 4.0 (21/10/2026); NIST-153 2012; NIST-97 2007, historical; RFC-8110 Informational2017; CERT-WPS revised10/05/2012; course slides ngày2021, nội dung cũ; ASUS-ADMIN-V02 updated08/06/2026.

## Catalog

Mọi rule dùng hợp đồng missing/conflict ở trên. Known non-X phải là giá trị được nhận diện, không là missing/unknown suite. Tên rút gọn unique_nondefault/min_length/avoids_common trong bảng tương ứng password_unique_nondefault/password_min_length/password_avoids_common ở registry; đây là policy do quản trị khai báo, không suy từ độ dài tối thiểu kỹ thuật mà router cho phép. Requirement PASS chỉ đảm bảo điều kiện hẹp; không tự gộp thành “safe”.

| Rule ID / Name | Criterion / Mode / Type | Required evidence | PASS / FAIL / UNKNOWN / N/A | Severity / Issue group | Recommendation / Reference / Limitation | Test cases |
|---|---|---|---|---|---|---|
| WIFI-OPEN-001 — Link encryption present | C-OPEN; Q; requirement B/P | Protocol/auth+cipher hoặc security IE đầy đủ | PASS known encrypted link, kể cả WEP chỉ qua điều kiện encryption-present; FAIL traditional Open+NONE; UNKNOWN Open-auth-only/missing cipher; Không dùng N/A cho target Wi-Fi; ngoài scope → NOT_ASSESSED | HIGH; `unencrypted_link` | Bảo vệ link phù hợp; public context có thể OWE. RFC-8110 §1,3,7; LOCAL-08 PDF14,23. Không suy TLS traffic plaintext | T01,T02,T03,T09 |
| WIFI-OWE-001 — OWE properties | C-OPEN/C-AUTH; Q; observation B | Recognized OWE AKM/profile | PASS ghi nhận OWE quảng bá encryption không xác thực; UNKNOWN profile chưa rõ; N/A known non-OWE; không FAIL | None; không vào risk | Dùng application security, authenticated access nếu cần. RFC-8110 §4.2,7; WFA-WPA3-V4 §4. Chỉ xác nhận quảng bá, Open partner BSSID đánh giá riêng | T02,T02b |
| WIFI-PROT-001 — WEP offered | C-PROT; Q; requirement B/P | WEP protocol/normalized security metadata | FAIL known WEP; PASS known non-WEP; UNKNOWN version chưa xác định; Không dùng N/A trong scope Wi-Fi; ngoài scope → NOT_ASSESSED | HIGH; `legacy_link` | Loại WEP, không cracking. NIST-97 ES,§3; LOCAL-08 PDF26,31 | T03,T09 |
| WIFI-PROT-002 — WPA1 offered | C-PROT; Q; requirement B/P | Protocol version hoặc WPA1 IE | FAIL known WPA1; PASS known non-WPA1; UNKNOWN không phân biệt version; Không dùng N/A trong scope Wi-Fi; ngoài scope → NOT_ASSESSED | HIGH; `legacy_link` | Loại WPA1 compatibility. NIST-97 §7; WFA-WPA3-V4 §2.5,3.4. Không substring-match mọi WPA string | T04,T05 |
| WIFI-ENC-001 — Legacy data cipher | C-ENC; Q; requirement B/P | Known WEP/TKIP từ summary hoặc pairwise/group; PASS cần full relevant suite list+group | FAIL một legacy data cipher đã biết; PASS đủ modern ciphers không legacy; UNKNOWN thiếu group/list chưa rõ; N/A known Open+NONE | HIGH; `legacy_link` | Bỏ WEP/TKIP ở mọi data cipher option. NIST-97 ES,§4.3; WFA-WPA3-V4 §2.5,3.4. Known bad component đủ FAIL dù field khác thiếu | T03,T04,T04b,T05,T05a |
| WIFI-ENC-002 — Modern cipher observation | C-ENC; Q; observation B | Full pairwise/group và recognized mode | PASS tất cả modern suites phù hợp mode; UNKNOWN group/mode/suite chưa biết; N/A known legacy hoặc Open/NONE. **Không tạo FAIL** | None; không vào risk | Positive về cipher, không “safe”. WFA-WPA3-V4 §2.5,3.5,5; LOCAL-08 PDF49. AES summary không tự CCMP; legacy do ENC-001 xử lý | T05,T05a,T04b |
| WIFI-MODE-001 — WPA3-only policy | C-AUTH; A; requirement P | `require_wpa3_only`; recognized mode/AKM | Policy=true: PASS supported WPA3-only; FAIL WPA2-only hoặc WPA2 fallback/Transition. UNKNOWN policy/mode/profile thiếu; N/A policy=false hoặc WEP/WPA1 đã thuộc legacy rules | MEDIUM; `authentication_policy` | Chỉ khi cần WPA3-only, di chuyển client rồi đổi mode. WFA-WPA3-V4 §2.2–2.4,3; DRAGON-PAPER introduction. Transition hợp lệ không tự lỗi | T07a,T07b,T20 |
| WIFI-PMF-001 — Required PMF by supported mode | C-PMF; Q; requirement B | Supported WPA3 mode/profile+MFPC/MFPR | Only: PASS1/1, FAIL0/0 hoặc1/0; Transition: PASS1/0, FAIL0/0. Transition1/1→UNKNOWN mode mismatch, không báo thiếu PMF. N/A known pure WPA2/Open/WEP/WPA1; missing/invalid0/1/unsupported→UNKNOWN | HIGH; `required_pmf` | Theo mode, không suy client negotiated state. WFA-WPA3-V4 §2.2–2.3,3.2–3.3. OWE PMF/Compatibility/override/192-bit chưa hỗ trợ→UNKNOWN, không áp Only mù quáng | T06,T06b,T07,T08,T20 |
| WIFI-PMF-002 — WPA2 PMF improvement | C-PMF; Q; hardening H | Known pure WPA2+valid MFPC/MFPR | PASS0/0 hoặc1/0 kèm enable/require recommendation; PASS1/1 không cần gợi ý. UNKNOWN bits thiếu/invalid; N/A other known modes. **Không FAIL/risk vì PMF optional** | None; không vào risk | Tăng cường khi client tương thích. WFA-SEC PMF; LOCAL-08 PDF19. H không phải yêu cầu WPA2 phổ quát | T05b,T05c,T08 |
| WIFI-WPS-001 — PIN registrar policy | C-WPS; A; requirement P | PIN external registrar enabled từ router configuration | FAIL explicitly enabled; PASS explicitly disabled; UNKNOWN chỉ WPS IE/PBC hoặc missing status; N/A known device không hỗ trợ PIN/WPS | MEDIUM; `wps_pin` | Tắt PIN registrar khi không cần; không xác nhận exploitability/lockout qua scan. CERT-WPS Overview/Solution, advisory2011/2012 | T10a,T10b,T10c |
| WIFI-WPS-002 — WPS advertisement | C-WPS; Q; observation B | Validated WPS IE/methods | PASS khi quan sát quảng bá, ghi cần kiểm tra PIN; UNKNOWN không thấy IE/output không hỗ trợ; N/A evidence rõ không áp dụng; không FAIL | None; không vào risk | Not observed không disabled, advertised không PIN-active. CERT-WPS; MS-BSS-ENTRY | T10,T10b,T10c |
| WIFI-PASS-001 — Shared Wi-Fi password policy | C-PASS; A; requirement P | Shared-passphrase mode; unique_nondefault, min_length, avoids_common | FAIL MEDIUM unique_nondefault=false; FAIL LOW declared min_length<12 hoặc avoids_common=false. PASS khi cả ba điều kiện đáp ứng; UNKNOWN field cần thiếu/rawPSK type chưa xét; N/A known Open/OWE/Enterprise không shared-passphrase | MEDIUM/LOW theo điều kiện; `wifi_password_policy` | Unique/nondefault, min12 đề xuất, tránh common patterns. LOCAL-06 PDF25–28; NIST-153 §2.2; ASUS-ADMIN-V02 General2. **12 là P, không chuẩn WPA/NIST**; chỉ kết luận policy, không actual password | T11,T11a,T11b,T11c |
| WIFI-ADMIN-001 — Administrator access policy | C-ADMIN; A; requirement P | Shared public factory credential status; local web enabled/transport | FAIL HIGH sharedfactory=true; FAIL LOW webenabled+transportHTTP. PASS notshareddefault và HTTPS, hoặc webdisabled bỏ transport subcheck. UNKNOWN điều kiện còn thiếu/other transport; toàn rule N/A chỉ khi xác nhận không có management interface trong scope | HIGH/LOW theo điều kiện; `administrator_access` | Credential riêng, ưu tiên HTTPS. LOCAL-08 PDF6,18; NIST-153 §2.2; ASUS-ADMIN-V02 General2/Advanced1. Không login/TLS audit; self-signed không tự FAIL hoặc auto-ignore warning | T12,T12a,T12b,T12c |
| WIFI-ADMIN-002 — Security maintenance | C-FW; A; requirement P | Model/version, vendor support/security-update status, source/time | FAIL known pending security update hoặc ended support; PASS supported+security updates current; UNKNOWN version-only/status thiếu; Không dùng N/A vì thiếu model/version; ngoài scope → NOT_ASSESSED | MEDIUM; `security_maintenance` | Áp security updates/đổi thiết bị hết hỗ trợ. NIST-153 §2.2; KRACK-PAPER/DRAGON-PAPER intro. Feature update không tự security issue | T13 |
| WIFI-ISO-001 — Guest/internal separation | C-ISO; A; requirement B/P | Guest enabled+guest/internal isolation | Guest=true: PASS isolation=true, FAILfalse, UNKNOWNmissing; N/A guest=false; guestunknown→UNKNOWN | MEDIUM; `guest_separation` | Tách guest/internal phù hợp context. NIST-153 §2.1.2. Tên Guest không evidence; không bypass testing | T14 |
| WIFI-ISO-002 — Client isolation policy | C-ISO; A; requirement P | `client_isolation_required` và setting | Required=true: PASS enabled/FAILdisabled; requiredunknown hoặc settingmissing→UNKNOWN; N/A required=false | MEDIUM; `client_isolation_policy` | Chỉ yêu cầu theo context untrusted clients. NIST-153 §2.1.2 là rationale segmentation, không bắt mọi nhà bật isolation | T14a |
| WIFI-REMOTE-001 — WAN administration scope | C-REMOTE; A; requirement P | WANenabled; needed; source restricted | PASS disabled; nếu enabled: PASS needed=true+restricted=true; FAIL needed=false hoặc restricted=false; UNKNOWN điều kiện cần thiếu; N/A known device không có WANmanagement | MEDIUM; `wan_administration` | Tắt nếu không cần, giới hạn nguồn nếu cần. ASUS-ADMIN-V02 General7/Advanced2; LOCAL-06 PDF30; NIST-153 §2.2. Không lặp credential/transport C-ADMIN; local port không chứng minh WAN | T15 |
| WIFI-ENT-001 — Enterprise server validation | C-ENT; A; requirement B/P | Supported TLS-based EAP; validation; configured trust restriction | FAIL validationdisabled hoặc trust explicitlyacceptsanyserver; PASS validationtrue+trustrestrictedtrue; UNKNOWN label-only/missing/unsupportedmethod; N/A known non-Enterprise | HIGH; `enterprise_validation` | Xác thực server theo method, không thu private key/credential. WFA-WPA3-V4 §6.1 áp WPA3 STA; LOCAL-08 PDF37–48,58. Policy tương tự WPA2 là P, không suy client settings từ beacon | T16 |

## Tránh báo lặp

PROT-001/002 và ENC-001 cùng target/snapshot gộp **legacy_link**, giữ Rule ID/evidence và chi tiết protocol/cipher. ENC-002, OWE-001, WPS-002, PMF-002 không tạo adverse finding thứ hai. MODE-001 chỉ xét WPA2/WPA3 policy, không thêm lỗi authentication lên WEP/WPA1. Không cộng điểm, không tăng severity theo số rule FAIL hoặc nguồn lặp. Không cần causal graph hoặc dùng AI tự gộp nguyên nhân.

## Test oracle ưu tiên v0.2

Đây là oracle thiết kế dùng cho tests/test_rules_v02.py và test_additional_cases_v02.py; kết quả chạy thật được ghi trong test receipt Phase9. Giữ T01–T25 và bổ sung nhánh nhỏ, dùng fixtures/parametrized pytest; không cần framework đánh giá riêng.

| Case | Input | Expected rule result / risk contribution |
|---|---|---|
| T01 | Quick Open+NONE | OPEN FAIL HIGH; ENC N/A; không đòi admin |
| T02 / T02b | OWE / Open partner BSSID khác | OWE PASS observation, OPEN PASS encrypted-link; partner riêng theo T01 |
| T03 | WEP+WEP | PROT/ENC FAIL, **1 legacy_link HIGH**, ENC-002 N/A |
| T04 / T04b | WPA1/TKIP / WPA2 pairwiseCCMP+groupTKIP | Legacy HIGH; không modern-cipher positive |
| T05 / T05a | FullWPA2 CCMP / summaryAES hoặc thiếugroup | Cipher PASS /UNKNOWN; không suy toàn bộ security từ summary |
| T05b / T05c | WPA2 PMF0/0 /1/0 | PMF-002 PASS+hardening, severity=null; không tăng risk |
| T06 / T06b | WPA3Only/SAE PMF1/1 /1/0 | PMF PASS /FAILHIGH khi mode xác định, không conflict |
| T07 / T07a / T07b | Transition1/0; Advanced requireOnly=true /false | PMF PASS; MODE FAILMEDIUM khi true/N/A khi false; Quick MODE NOT_ASSESSED |
| T08 / T09 | PMFmissing /authunknown | Rule phụ thuộc UNKNOWN, không missing→false/LOW |
| T10 / T10a / T10b / T10c | WPSmissing /PINenabled /advertised-only /PBC-only | UNKNOWN /reported FAILMEDIUM /observationPASS+PINUNKNOWN /không FAILPIN |
| T11 / T11a / T11b / T11c | Unique=false /min8 hoặc avoidscommon=false /unique=true,min≥12,avoidcommon=true /missing hoặc OWE | MEDIUM /LOW /PASS policy-only /UNKNOWN hoặc N/A đúng applicability |
| T12 / T12a / T12b / T12c | Sharedadmin=true /notshared+HTTP /notshared+HTTPS hoặc webdisabled /transportmissing | HIGH /LOW /PASS applicable subchecks /UNKNOWN; unique factory không sharedpublic |
| T13 | Security updatepending /version-only | FAILMEDIUM /UNKNOWN |
| T14 / T14a / T15 / T16 | Guestnotisolated /requiredclientisolationoff /unneededWAN /TLS-EAPvalidationoff | MEDIUM /MEDIUM /MEDIUM /HIGH; missing applicability→UNKNOWN |
| T17 / T18 | SameSSID khácBSSID /hiddenSSID | Target riêng /không tác động severity |
| T19 | WPA2 PMF conflict và independent TKIPknown | PMF UNKNOWN; legacy HIGH vẫn giữ; không xóa evidence |
| T20 | New/unknown suites hoặc unsupportedCompatibility/override | Mode-dependent UNKNOWN; raw giữ lại, không giả WPA3Only |
| T21 / T22 | Đổi RSSI/devicecount /không có securitymetadata | Không đổi risk vì performance /risk=null+insufficient evidence |
| T23 | Advanced reporteddefaultadmin=true chưa verified | HIGH administrator_access, provisional=true; không chặn assessment |
| T24 / T25 | Đổi registry sau save /inventedID | Snapshot/version cũ giữ nguyên /reject invalid refs |

Synthetic/recorded observations ghi nhãn; expected outcomes dựa nguồn/catalog đã duyệt. Reported fields không là verified; mọi PASS vẫn giới hạn scope. Các subcases thiếu/mâu thuẫn được dùng lại bằng parametrization thay vì nhân bộ test phức tạp.


Làm rõ oracle T19 khi triển khai: protocolWEP đã biết làm PMF N/A, nên fixture conflict dùng WPA2+TKIPknown để kiểm tra PMF UNKNOWN độc lập với legacyHIGH. Không đổi severity/policy. Scope bị loại rõ trả NOT_ASSESSED, không UNKNOWN. Xem docs/evaluation/rules_validation_matrix.md.
