# Báo cáo hoàn thiện Security Assessment Pipeline

## Thay đổi và phạm vi

Tiếp tục từ HEAD `e5a439b` trên `feature/linux-collector`, đối chiếu kiểm toán cơ sở `6036955`. Giữ nguyên bản báo cáo kiểm toán đang sửa dở, helper hệ thống, Polkit, USB Monitor Mode, dumpcap lifecycle và driver. Không phát sinh thay đổi Router Admin. Không gọi AI API thật hay sửa hồ sơ gốc.

| Hạng mục | Trước | Sau |
|---|---|---|
| PCAPNG từ Live/Import | Hai đường trích xuất, một đường bỏ PMF dạng True/False | Cùng parser và projection. Nút nhập PCAP ở Security Assessment chuyển sang Capture Evidence. Adapter snapshot cũ dùng parser chung. |
| Knowledge | Tìm substring trên cả unknown, loại PMF khi quá sáu topic | Dùng giá trị đã đọc theo từng variant, profile ứng viên và ngân sách UTF-8. Đảm bảo PMF, cipher, PSK/SAE Transition và giới hạn thụ động. |
| Rules và risk | Luồng Rules cũ gán max severity; Live thiếu lớp quan sát có điều kiện | Capture gửi technical observations/conformance/hardening cùng refs; AI đánh giá độc lập theo rubric. Các tính năng snapshot cũ còn hoạt động. |
| Provider | Luồng Capture chưa có adapter thống nhất, file chưa có rubric và scope có cấu trúc | Interface giữ nguyên, thêm adapter OpenAI-compatible, prompt chung, contract có phiên bản, validator và replay tương thích. |

## File và hợp đồng

- **Processing:** `collector/{security,normalization,pipeline,scope}.py`, `src/secure_wave/collectors/tshark_extractor.py`, `processing/{compact_evidence,technical_rules,methodology,validate_ai_output}.py`.
- **Workflow và GUI:** `application/wifi_evidence/{service,workflow}.py`, `gui/pages/{assessment,capture_evidence}.py`. Import và Live đều có envelope và manifest replay; nút Save Assessment tạo bản lưu riêng cho file nhập.
- **AI:** `ai_core/{input,egress,prompt}.py`, `ai_core/providers/openai_compatible.py`, `src/secure_wave/ai/provider.py`. Dùng cùng HTTP transport, giữ endpoint/model/key ở cấu hình.
- **Contracts:** `analyzer_input.schema.json` kiểm envelope và Knowledge; Compact giữ schema nền 1.0 và thêm context 1.1.0 gồm source/scope/quality/technical checks/methodology. Full và Compact thêm lý do theo feature. Output 1.1.0 thêm evidence state và rule disagreements; giữ đọc dạng 1.0, vẫn áp các kiểm tra căn cứ mới. File replay của hồ sơ cũ tách riêng khỏi bản đã lưu.
- **KB, tài liệu và test:** `knowledge_base/index.json`, `retriever.py` và các topic; `tests/test_tshark_v02.py` chuyển điểm mock vào reader chung, giữ kỳ vọng nghiệp vụ; `tests/test_unified_security_pipeline.py`; hai mẫu `examples/ai_handoff/`; [phương pháp](SECURITY_ASSESSMENT_METHODOLOGY.md) và [bàn giao AI](AI_INTEGRATION_GUIDE.md).

KB có 20 topic, bao gồm Open, WEP, WPA/TKIP, WPA2/3 Personal và Enterprise, Transition, RSN, cipher, AKM, PSK, SAE, OWE, PMF, WPS, trao đổi authentication, giới hạn capture, bất định/risk và tổng quan protocol. Mỗi topic chứa điều kiện, bằng chứng tối thiểu, kết luận cho phép và giới hạn kèm metadata nguồn. Đối chiếu [IEEE 802.11-2024](https://standards.ieee.org/ieee/802.11/10548/), [WPA3 v4.0 §§2.2–2.5, 3.2–3.5, 6.1, 15](https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf), [RFC 8110 §§4–5](https://www.rfc-editor.org/rfc/rfc8110.html), [CERT VU#723755](https://www.kb.cert.org/vuls/id/723755), [CCCS ITSP.80.002](https://www.cyber.gc.ca/en/guidance/wi-fi-security-itsp80002/) và [NIST SP 800-30 Rev. 1](https://csrc.nist.gov/pubs/sp/800/30/r1/final). [NIST SP 800-97](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-97.pdf) xác nhận withdrawn từ 31-12-2025, chỉ dùng lịch sử.

## Nghiệm thu

| Capture thật đã lưu | Beacon đếm lại | Live/Import trùng biến thể và thống kê | PMF trong Knowledge |
|---|---:|---|---|
| `assessment_2bd39fdcc5834b0c9931fc73b54f5092` | 223 | Có | Có |
| Đối chiếu A | 222 | Có | Có |
| Đối chiếu B | 178 | Có | Có |
| Đối chiếu C | 231 | Có | Có |
| Đối chiếu D | 170 | Có | Có |

Đọc ngoại tuyến bằng TShark thật, xác nhận SHA-256 khớp Full Evidence đã lưu. Phiên ưu tiên có RSN 1, CCMP-128, PSK và SAE, MFPC=true và MFPR=false. Adapter snapshot đọc đúng cả hai bit. Knowledge có PMF và Transition. Input có rubric, checks, nguồn và giới hạn; negotiated security, mật khẩu, firmware và WPS PIN vẫn chưa xác định. Không thu RF mới vì phạm vi không thay đổi lifecycle.

**Regression cuối: 325 đạt, 0 lỗi, 0 bỏ qua.** Lần chạy đầy đủ dùng cả PCAPNG ưu tiên 223 Beacon và PCAPNG tham chiếu riêng 2.825 frame. Bản replay của phiên ưu tiên đã qua adapter HTTP giả và lưu Output 1.1 vào thư mục kiểm thử tạm, không thay dữ liệu gốc. Regression có ca tổng hợp Open, WEP, WPA/TKIP, các profile WPA2/3, OWE, PMF, selector không nhận diện và xung đột. Transport giả kiểm cả Chat Completions và Responses, cùng prompt, đúng envelope, không gửi định danh mẫu hoặc credential trong body. Không dùng Ground Truth làm đáp án provider hoặc làm chứng cứ duy nhất cho phương pháp.

## Bàn giao và giới hạn

Khởi chạy với `bash scripts/run_ubuntu.sh`. Người phụ trách AI dùng [guide](AI_INTEGRATION_GUIDE.md) để đăng ký provider, xem cấu trúc hợp đồng và phát lại capture. Dùng mẫu tổng hợp để kiểm hình dạng request/response, sau đó kiểm model bằng hồ sơ được phép và cấu hình được xác minh độc lập. Không đánh đồng PASS cấu trúc với độ đúng của model.

Live trước đây từng có phiên 0 Beacon do đường nhận monitor không ổn định. Nghiệm thu lần này nằm từ PCAPNG đã lưu trở đi. Capture import có thể chứa Probe Response và metadata management; pipeline không suy luận negotiated security. Hồ sơ Beacon-only không trả được thông tin thực thi ở client hoặc toàn mạng. Validator kiểm category–field–topic và một số phát biểu vượt phạm vi, còn ngữ nghĩa tự do, khả năng link fingerprint, chính sách lưu của provider và chất lượng đánh giá của model thật cần nghiệm thu riêng. Output 1.1 có thể cần chọn chế độ prompt-only với máy chủ không hỗ trợ toàn bộ JSON Schema.

**Trạng thái bàn giao: AI-READY.** Parser Live/Import cho kết quả tương đương trong tập kiểm tra, Knowledge bao phủ PMF và Transition, các contract/rubric/prompt/provider adapter và validator đã qua hồi quy, gồm cả phát lại file đã lưu. Trạng thái này chỉ cho phép bắt đầu tích hợp và đo chất lượng model thật.
