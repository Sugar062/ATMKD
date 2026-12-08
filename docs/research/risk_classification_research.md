Thông qua checkpoint Phase 2 ngày 07/12/2026: 12 criteria, 18 rules, Quick9/Advanced18, LOW/MEDIUM/HIGH. Severity và ngưỡng là policy dự án; đã được phép triển khai.

# Risk Classification Research — v0.2-approved

**Chính sách đã được thông qua và triển khai.** Mục tiêu là ưu tiên xử lý các vấn đề cấu hình đã xác định từ evidence hiện có, không ước lượng xác suất bị tấn công/full organizational risk. Quick và Advanced dùng cùng policy, khác phạm vi dữ liệu/rules.

## Căn cứ và lựa chọn

NIST-30 (SP800-30r1, 2012) §2.3.1–2.3.3 phân biệt likelihood, impact, uncertainty và qualitative assessment. Nguồn **không bắt buộc ba mức hoặc quy định severity Wi-Fi của đồ án**. NIST-153 §2.1–2.2 hỗ trợ đánh giá cấu hình theo nhu cầu/phạm vi; LOCAL-07 PDF1–2 giải thích không bảo đảm an toàn tuyệt đối. Thiếu dữ liệu impact/threat frequency nên không tạo score0–100, trọng số hoặc xác suất.

| Phương án | Phù hợp/hạn chế | Đề xuất |
|---|---|---|
| Binary | Dễ cho từng điều kiện, quá thô cho toàn mạng; vẫn cần UNKNOWN | Dùng PASS/FAIL ở rule, không safe/unsafe toàn mạng |
| Three levels | Dễ giải thích, ít ranh giới, đủ tách lỗi nền tảng và policy hạn chế | **LOW / MEDIUM / HIGH**, định nghĩa và expected cases rõ |
| Four levels | Critical cần impact chắc chắn; INFO không phải risk | Không cần |
| Five levels | NIST-30 có ví dụ qualitative năm mức; scanner thiếu căn cứ cho các ranh giới bổ sung | Không cần |
| Findings only | Bám sát evidence/scope, so history bằng groups được | Bảng findings là kết quả chính; overall chỉ tóm tắt các vấn đề đã xác định, không xác suất |
| Weighted scoring | Cần calibration/threshold/dependencies, hiện thiếu dữ liệu | Không dùng |
| Likelihood×impact matrix | Cần asset/impact/likelihood/time horizon không có từ beacon | Không dùng |

## Ba mức đã duyệt: policy của nhóm

| Severity | Định nghĩa | Ví dụ catalog v0.2 |
|---|---|---|
| HIGH | Suy yếu bảo vệ nền tảng hoặc vi phạm yêu cầu mode đã xác định, cần ưu tiên xử lý | Open thiếu mã hóa link; WEP/WPA1/TKIP; shared public default admin; known WPA3Only thiếu PMF; TLS-EAP server validation tắt |
| MEDIUM | Control/exposure/policy quan trọng không đáp ứng, cần context và dữ liệu phù hợp | WPS PIN registrar; shared/default/reused Wi-Fi passphrase; guest isolation thiếu; pending security update; WAN admin không cần/không giới hạn; WPA2 fallback trái nhu cầu WPA3-only |
| LOW | Vi phạm policy cấu hình đơn giản, tác động hạn chế hơn; vẫn cần vấn đề cụ thể | Declared minimum passphrase<12 hoặc policy không tránh chuỗi phổ biến; giao diện web quản trị nội bộ dùng HTTP theo khai báo |

Đây là thứ tự ưu tiên dự án, không mô hình tổn thất đã calibration. **LOW phải có issue cụ thể, không mặc định cho WPA2/WPA3 hoặc missing data.** Min12 là policy dự án đã duyệt, không yêu cầu WPA/NIST; HTTP nội bộ khác WAN exposure. Không lấy CVSS của advisory để gán mạng.

PMF optional trong WPA2 là **hardening**: PASS điều kiện hợp lệ + gợi ý, severity=null. OWE/WPS advertisement/positive cipher là observation, không vào risk. Phân biệt cấu hình có thể cải thiện với cấu hình không đáp ứng yêu cầu.

## Tổng hợp đơn giản và tránh trùng

1. Chọn mode/scope; đánh giá evidence. Missing/conflict không tạo FAIL. Reported đủ điều kiện vẫn có finding và nhãn nguồn; không bắt verified hoặc điền đủ form.
2. Gom theo **target + snapshot + issue_group** ghi trong catalog. WEP/WPA1/cipher legacy → một nhóm `legacy_link`; giữ các Rule ID/evidence và chi tiết bên trong. Đây là nhóm xử lý chung, không khẳng định đã chứng minh cùng nguyên nhân vật lý. Không xây causal graph.
3. Severity nhóm = mức cao nhất trong adverse findings của nhóm; tổng hợp = mức cao nhất giữa các nhóm. Không cộng mức/điểm, không tăng risk vì nhiều rule hoặc nhiều nguồn lặp, không để PASS/AI bù FAIL.
4. Không adverse finding → `configuration_risk=null`, hiển thị **No Risk Findings Detected** nếu đã đánh giá được phần nào. Nếu không có requirement PASS/FAIL trong scope → null + **Insufficient Evidence**, hoặc **No Applicable Checks** nếu mọi rule N/A. Chưa chạy → Not assessed. Null/Unknown không phải mức thứ tư.
5. Known HIGH vẫn HIGH dù field khác thiếu; known LOW chỉ LOW trong các vấn đề đã xác định, không loại trừ issue chưa biết. Hiện Partial/conflicting fields cạnh risk, không tự nâng/hạ severity vì thiếu dữ liệu.
6. Hiển thị basis từng finding. `provisional=true` nếu **bất kỳ nhóm góp vào risk** còn dựa trên assertion reported chưa verified. Observed không tự verified. Lưu mode/version/snapshot, không sửa history khi có evidence/policy mới.

PROT-001/002 + ENC-001 có thể tạo nhiều rule FAIL nhưng một legacy group. ENC-002 không tạo FAIL; MODE-001 không thêm fallback finding cho WEP/WPA1. ADMIN-001 kiểm tra credential/transport, REMOTE-001 kiểm tra WAN exposure nên không lặp cùng điều kiện. Independent issues như guest isolation và default admin vẫn giữ riêng, không cộng thành mức trên HIGH.

## Risk khác completeness

UI dùng bộ đếm theo **rule**: Evaluated (PASS+FAIL), Unknown, Not applicable; thêm Not assessed/out of scope và Conflicting fields. Không lấy observation/hardening PASS làm tỷ lệ an toàn; không cần coverage% hoặc confidence%.

Completeness: **Not assessed / Partial / Complete within selected scope**. Partial khi còn UNKNOWN hoặc subcheck UNKNOWN/conflict ảnh hưởng điều kiện trong scope; Complete khi mọi điều kiện áp dụng đã được đánh giá. FAIL do một subcheck biết vẫn có thể Partial nếu subcheck khác thiếu. Toàn N/A → No applicable checks. Complete trong Quick không nghĩa toàn router đã được kiểm tra. Advanced thiếu admin vẫn chạy; admin NOT_ASSESSED trong Quick không làm Quick Partial. Số rule FAIL khác số nhóm issue; dashboard đếm nhóm.

## Expected examples

| Evidence/scope | Findings | Overall đề xuất | Giới hạn |
|---|---|---|---|
| Quick Open+NONE | OPEN FAIL HIGH; admin ngoài scope | HIGH | PMF/WPS có thể UNKNOWN; không đòi admin form |
| Quick WEP+WEP | PROT/ENC legacy FAIL | HIGH, **1 nhóm** | Không tính rủi ro hai lần |
| Quick WPA2/CCMP đủ, PMF1/0 | Cipher PASS; PMF PASS+hardening | null nếu không issue khác | Không tự LOW; WPSmissing vẫn Partial |
| Quick WPA3Only/SAE, PMFmissing | PMF UNKNOWN | null nếu không issue khác | Hạn chế dữ liệu, không PASS/LOW giả |
| Advanced Transition1/0, requireOnly=false | PMF PASS, MODE N/A | null nếu không issue khác | Transition không bị phạt chỉ vì tên |
| Advanced Transition1/0, requireOnly=true | MODE FAIL MEDIUM | MEDIUM | Policy mismatch, không gọi protocol invalid |
| Advanced min8, unique=true, avoidcommon=true | Password policy FAIL LOW | LOW, provisional nếu reported | Không biết actual password; min12 là P |
| Advanced shareddefaultadmin=true, form khác trống | ADMIN FAIL HIGH | HIGH, provisional | Partial, vẫn đánh giá được |
| Quick PMF conflict + TKIP known độc lập | PMF UNKNOWN, ENC FAIL | HIGH | Giữ conflict, không che known issue |
| Quick không có security metadata | Các rule UNKNOWN/N/A có căn cứ | null | Insufficient evidence, không default LOW |

## Vai trò AI và thứ tự hành động

Rules kiểm tra kỹ thuật và tạo findings/groups/risk. AI phân tích tổng thể, giải thích tác động và mối liên hệ giữa issues, xét context được cung cấp (home/public/small office), ưu tiên khuyến nghị và chỉ ra thông tin cần bổ sung. Chỉ dùng Rule/Evidence/Source ID có thật; liên hệ chưa được evidence chứng minh phải ghi là suy luận có điều kiện.

Thứ tự deterministic mặc định HIGH → MEDIUM → LOW, rồi hardening và đề nghị xác minh. AI có thể đề xuất trình tự hành động theo context, nhưng không sửa status/severity/group/risk hoặc tự hạ HIGH vì mạng public. AI không tạo evidence/attack claim; API lỗi vẫn có đầy đủ kết quả rules. Bổ sung rubric và case quan hệ/ưu tiên ở [AI evaluation](ai_evaluation.md).

**Checkpoint đã thông qua:** người dùng xác nhận12criteria/18rules, Quick9/Advanced18 và LOW/MEDIUM/HIGH. Engine triển khai ở security/assessment.py; tests ở test_rules_v02.py và test_additional_cases_v02.py. Không cần approval lặp lại.
