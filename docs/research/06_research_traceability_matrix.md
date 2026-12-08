# Research Traceability Matrix — cập nhật v0.2-draft

O = kết luận nguồn chính thức, P = nghiên cứu khoa học, D = quyết định thiết kế của nhóm được đề xuất; không coi D là chuẩn. Security rule IDs trong Phase 2 là **draft**, chưa là policy được chấp thuận.

| Research Topic | Research Question | Reference ID | Page/Section | Extracted Finding | Reliability | Applicable Feature | Applicable Rule | Implementation Decision | Verification Status |
|---|---|---|---|---|---|---|---|---|---|
| BSS/ESS | Một SSID có một AP không? | LOCAL-02; MS-BSS-ENTRY | PDF13–15/36; dot11Bssid | Nhiều BSS dùng cùng SSID | D/C, O | Select/detail/merge | All | BSSID/interface identity, không SSID fallback | Đã đọc, baseline bug xác nhận code |
| Data availability | Có lấy password/firmware qua beacon? | MS-BSS-ENTRY; NIST-153 | Members; §2.2 | API trả quảng bá BSS; management config cần nguồn tương ứng | C/A, O+D | Manual/import | WIFI-ADMIN-001/002 | Không tự tạo fields quản trị | Docs verified; chưa Native live |
| Async scan | ERROR_SUCCESS nghĩa scan xong? | MS-SCAN | Remarks | Trả ngay, notifications/timeout | C, O | Native scanner | None | Register→Scan→Wait→GetList; freshness | Đã đọc; implementation phase3 |
| Memory | IE offset tính từ đâu? | MS-BSS-ENTRY/MS-BSS | ulIeOffset/ulIeSize/Remarks | Offset từ entry, API buffer cần free | C, O | RSN parser | WIFI-PMF-001/002 | Bounds trước đọc, finally free/close | Docs verified, ABI test pending |
| Access | Vì sao ACCESS_DENIED? | MS-LOCATION | Which APIs affected | Precise location consent | C, O | Capability/errors | None | Hướng dẫn settings, không elevate | Đã đọc, OS paths chưa live thử |
| Legacy security | Có chấp nhận WEP/TKIP? | NIST-97; LOCAL-08; WFA-WPA3-V4 | ES/§4.3; PDF26/31/50; §2.5/3.4 | Legacy crypto cần thay | A/D, O | Rules/recommendations | WIFI-PROT-001/002; ENC-001 | FAIL có evidence; severity do D đề xuất | Đủ cơ sở nguyên lý, policy draft |
| Open vs OWE | Không password có là plaintext? | RFC-8110; WFA-WPA3-V4 | §1/4.2/7; §4 | OWE encryption không authentication | A, O | Normalize/criteria | WIFI-OPEN-001/OWE-001 | Không đánh đồng OWE với Open | Đã đọc |
| PMF | WPA3 phải MFPR=1 mọi beacon? | WFA-WPA3-V4 | §2.2–2.4; §3.2–3.3 | Only/Transition/Compatibility khác nhau | A, O | Profile-aware rules | WIFI-PMF-001/002 | Không áp Only rule cho Transition/override | Đã đọc, classifier chưa thực hiện |
| New profiles | Base RSNE đủ kết luận WPA3? | WFA-WPA3-V4 | §2.4/5/15 | RSN overriding quảng bá profile khác | A, O | Evidence parser | WIFI-MODE-001 | Unsupported → Unknown, giữ IEs | Đã đọc relevant; full IEEE unavailable |
| WPS | Mọi WPS là đang khai thác được? | CERT-WPS | Overview/Solution | PIN external registrar có rủi ro thiết kế | A, O | WPS manual/IE | WIFI-WPS-001/002 | Advertised≠verified PIN active; không exploit | Đã đọc; firmware-specific unknown |
| Enterprise | 802.1X label đủ PASS? | LOCAL-08; WFA-WPA3-V4 | PDF37–48/58; §6.1 PDF24 | EAP/cert/client policy cần nguồn khác | D/A, O | Manual scope | WIFI-ENT-001 | Không suy EAP method từ beacon | Lý thuyết/docs verified |
| Isolation | Guest và internal nên chung trust? | NIST-153 | §2.1.2 | Phân tách WLAN theo security profile | A, O | Manual config | WIFI-ISO-001 | Chỉ FAIL khi applicable và có evidence | Docs verified; không live probe |
| Firmware | Nhãn WPA2/3 chứng minh patched? | KRACK-PAPER; DRAGON-PAPER | Abstract/Introduction | Implementation có thể lỗi độc lập label | B, P | Limitations/manual | WIFI-ADMIN-002 | Không gán CVE theo protocol | Relevant sections, không exploit |
| Performance | RSSI thấp là security flaw? | LOCAL-01/08; LOCAL-10 | fading; goals; §II–VI | Signal/coverage khác crypto/access | D/B, P+D | Detail/report | None | Performance tách riêng | Đã đối chiếu |
| Device inventory | Unknown vendor/MAC là attacker? | SCAPY/NMAP; code | ARP/host discovery | Reply/inventory không chứng minh intent | C/E, O+D | Local devices | None | Remove suspicious heuristics | Code xác nhận, thiết kế đề xuất |
| Offline capture | Mọi PCAP có RSN? | NPCAP; TSHARK | raw802.11; -r/-e/-T | Fake Ethernet/không management không đủ | C, O | Import preview | All IE-dependent | Check linktype/fields/target/time | Docs verified, TShark absent |
| Risk scale | Có căn cứ score100 không? | NIST-30; baseline code | §2.3.1–2.3.3 | Định lượng cần dữ liệu/mô hình, qualitative cần definitions | A/E, O+D | Risk policy | All | Không cộng điểm; proposal 3 bins và unknown riêng | Chờ người dùng phê duyệt |
| Provenance | Xung đột có nên overwrite? | NIST-30; user requirements | Uncertainty; yêu cầu15 | Missing/conflict cần công khai | A, O+D | Evidence merge/history | All | Append evidence + explicit resolution | Quyết định thiết kế, chưa implement |
| AI | JSON hợp lệ có bảo đảm đúng? | NIST-AI; OWASP-LLM | §2.2/2.4; LLM01 | Confabulation/injection vẫn có | A/C, O+D | AI validator | Deterministic immutable | Validate IDs/status, flag text, human rubric | Docs verified; API chưa gọi |
| Explainability | Lợi ích AI đã được đo? | LOCAL-10/11; NIST-AI | Survey/report; §2.2 | Không có benchmark đúng use-case này | B/E/A, P+D | Evaluation | None | Pre-register rubric Rules vs Rules+AI | Chưa thí nghiệm, không claim gain |

## Quyết định v0.2-draft

| Research Topic | Research Question | Reference ID | Page/Section | Extracted Finding | Reliability | Applicable Feature | Applicable Rule | Implementation Decision | Verification Status |
|---|---|---|---|---|---|---|---|---|---|
| Scope | Cần đủ router fields mới chạy? | NIST-153; NIST-30 | §2.1–2.2; §2.3.1 uncertainty | Scope/uncertainty cần công khai | A,O+D | Quick/Advanced | Q9/A18 | Thiếu admin không chặn; ngoài scope NOT_ASSESSED | Draft, chưa runtime |
| WPA2 PMF | Optional có phải vi phạm? | WFA-WPA3-V4; WFA-SEC | §2.2–2.3; PMF overview | Không áp WPA3 requirement lên WPA2 phổ quát | A,O+D | Hardening | WIFI-PMF-001/002 | Valid WPA2 PASS+gợi ý, không severity | Rechecked |
| Duplicate risk | Protocol/cipher có nhân rủi ro? | NIST-30; project policy | §2.3.1 aggregation | Phải rõ quan hệ/tổng hợp, không additive Wi-Fi weights | A,O+D | Issue grouping | WIFI-PROT-001/002; WIFI-ENC-001/002; WIFI-MODE-001 | legacy_link, positive ENC-002, MODE loại legacy | D, chưa engine |
| Password policy | Strength không nhận password? | LOCAL-06; ASUS-ADMIN-V02 | PDF25–28; General2 | Chỉ có thể đánh giá policy khai báo | D/C,O+D | Optional Advanced | WIFI-PASS-001 | Unique/nondefault/common/min12; min12 là P | Sections read, chưa calibration |
| Admin access | Transport/default từ scan? | LOCAL-08; ASUS-ADMIN-V02 | PDF6/18; General2/Advanced1 | Đây là router management config | D/C,O+D | Manual/import | WIFI-ADMIN-001 | Credential/HTTP/HTTPS flags, không login/TLS audit | Source read, router unverified |
| WAN scope | WAN enabled luôn lỗi? | ASUS-ADMIN-V02; LOCAL-06 | General7/Advanced2; PDF30 | Cần mục đích/giới hạn nguồn | C/D,O+D | Context | WIFI-REMOTE-001 | Không lặp transport/credential; localport không WAN | Source reviewed |
| Enterprise | Chuẩn áp client hay AP? | WFA-WPA3-V4 | §6.1,PDF24 | WPA3 STA validation cho TLS-based EAP | A,O | Minimal config check | WIFI-ENT-001 | Supported method/validation/trust flags, missing UNKNOWN | Section rechecked |
| AI | Giá trị ngoài explain từng lỗi? | NIST-AI; OWASP-LLM | §2.2/2.4; LLM01 | Context/relations phải bám evidence | A/C,O+D | Overall/context/priority/missing | All immutable | Prompt+schema/IDs+human rubric, không autonomous tool | Chưa API experiment |
