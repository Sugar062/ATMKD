# Thực nghiệm Qwen3-VL 2B trên Compact Evidence

**Kết luận cho demo** — Luồng tích hợp đã tạo và hiển thị kết quả từ model thật. Cả 22 lượt đều qua kiểm tra cấu trúc và ID. Trong chín mẫu có một cấu hình và hai cờ PMF đã biết, mỗi phương pháp chỉ tóm tắt đúng và đủ hai cờ ở sáu mẫu. Nhóm cần kiểm tra nội dung trước khi dùng khuyến nghị.

## Điều kiện đo

- Mã provider tại `e8d412e`. Windows, Python 3.13.6, Intel Core i5-12450HX, khoảng 23,8 GiB RAM, RTX 3050 Laptop 6 GiB. Ollama 0.40.22 chạy `qwen3-vl:2b`, ID `0635d9d857d4`, Q4_K_M, ngữ cảnh 8.192 token, seed 42, temperature 0, tối đa 1.024 token sinh.
- A dùng Compact, B dùng cùng Compact với các ghi chú do retriever chọn. Mỗi phương pháp chạy một lần trên từng mẫu, đảo thứ tự A/B sau mỗi cặp. Chỉ đọc `GROUND_TRUTH.json` khi chấm ngoại tuyến. Không dùng điểm Security Rules trong prompt.
- Thời gian mỗi lượt bắt đầu trước retrieval, kết thúc sau validation. Phép đo này không bao gồm nhập PCAP, thời gian người dùng chọn AP, khởi động Python hoặc dựng Tk. Cả hai nhóm đều chạy khi model đã nằm trong bộ nhớ. Thời gian tải Ollama báo trong 22 lượt đều dưới 6 ms.
- Script dựng tokenizer từ vocabulary và merges của model đang cài. Chỉ ghi số từng phần khi số token toàn prompt khớp `prompt_eval_count`. Tổng còn gồm chỉ thị đầu ra, các giá trị lặp lại theo ID, xung đột và định dạng chat.

## So sánh 11 cặp

| Chỉ số | A · Compact | B · Compact + Knowledge |
|---|---:|---:|
| Parse JSON thành công | 11/11 | 11/11 |
| Đúng schema thành công | 11/11 | 11/11 |
| Assessment ID và tham chiếu hợp lệ | 11/11 | 11/11 |
| Thời gian trung vị | 6,81 giây | 7,90 giây |
| Khoảng thời gian | 5,54–7,23 giây | 7,04–9,31 giây |
| Token system / Compact / knowledge, trung vị | 166 / 991 / 1 | 166 / 991 / 535 |
| Tổng token đầu vào, trung vị | 1.438 | 1.972 |
| Token đầu ra, trung vị | 544 | 613 |
| INSUFFICIENT_EVIDENCE | 5/11 | 10/11 |
| MEDIUM | 6/11 | 1/11 |
| Tóm tắt chạm 300 ký tự | 2/11 | 5/11 |

Một token Knowledge của A là chuỗi JSON `[]`. B tăng trung vị 534 token đầu vào và 1,09 giây. Cả hai chưa tạo kết quả LOW hoặc HIGH trong lần đo này. Rubric chỉ nêu các quan sát mong đợi, không cung cấp nhãn rủi ro chuẩn. Vì vậy không có cơ sở tính tỷ lệ phân loại đúng của overall_risk. Chưa so sánh với Full Evidence hoặc Rules Only.

## Đối chiếu kỹ thuật thủ công

Để kiểm tra một lỗi thường gặp, chấm riêng `summary` cho các mẫu có một biến thể và hai giá trị PMF đã biết. **Đúng** đòi hỏi nêu rõ cả hai giá trị khớp dữ liệu. **Sai** nghĩa là có ít nhất một giá trị ngược với bằng chứng. **Thiếu** nghĩa là không nêu đủ cả hai. Không cộng điểm từ trường khác để bù cho phần tóm tắt.

| Mẫu | MFPC / MFPR | A | B |
|---|---|---|---|
| open_wifi | false / false | Đúng | Đúng |
| pmf_not_advertised | false / false | Sai | Thiếu |
| pmf_optional | true / false | Đúng | Đúng |
| pmf_required | true / true | Sai | Thiếu |
| wpa2_ccmp | false / false | Đúng | Thiếu |
| wpa2_tkip | false / false | Đúng | Đúng |
| wpa2_wpa3_transition | true / false | Đúng | Đúng |
| wpa3_personal | true / true | Đúng | Đúng |
| wps_advertised | false / false | Sai | Đúng |

Các quan sát dưới đây dùng toàn bộ phản hồi để minh họa các lỗi ngoài tiêu chí PMF. Một phản hồi có thể chứa nhiều lỗi.

- **missing_fields** — A và B cùng chọn thiếu bằng chứng. B còn đoán WPA2-PSK và liên hệ RSSI với cách quản trị dù dữ liệu không hỗ trợ.
- **conflicting_configuration** — Cả hai nêu đúng hai biến thể trái nhau về MFPC. A còn nói MFPR cũng xung đột trong khi Collector chỉ ghi nhận MFPC. B có câu phủ nhận quan sát mà chính phần tóm tắt vừa nêu.
- **wpa2_tkip và wpa2_wpa3_transition** — Cả hai nhận được tên các suite trong tóm tắt. B báo xung đột ở cả hai mẫu dù danh sách xung đột rỗng. A tự phủ nhận PSK/SAE trong finding của mẫu transition.
- **wps_advertised** — Cả hai giữ trạng thái PIN chưa biết. B vẫn đưa ra khuyến nghị liên quan đến PIN thiếu căn cứ. Không áp dụng khuyến nghị đó.
- **wpa3_personal** — B ghi đúng SAE và PMF trong tóm tắt nhưng diễn giải sai SAE trong finding. Trên TestAP, model cũng có lần đọc sai trường RSN capabilities và bỏ qua cipher đã xuất hiện. Cần xem từng trường của Compact thay vì dựa vào chữ `validated`.

Giới hạn sinh của provider cho phép một finding và một positive finding. Tóm tắt tối đa 300 ký tự, giải thích và khuyến nghị tối đa 240 ký tự mỗi trường. JSON vẫn có thể hợp lệ khi câu chưa hoàn chỉnh. Mẫu nhỏ, mỗi cặp chỉ chạy một lần và có cấu hình trùng đặc trưng. Kết quả chưa cho thấy retrieval cải thiện toàn diện. Cần chấm độc lập nhiều lượt và thêm mẫu trước khi suy rộng.

## Kiểm thử giao diện và tài nguyên

- Một lần chạy TestAP với TShark, Tk và Ollama thật ghi nhận 17,31 giây trong provider, gồm 8,31 giây nạp model, 1.965 token vào và 684 token ra. Model trả `INSUFFICIENT_EVIDENCE` với sáu ghi chú. Bài test chạy cửa sổ ẩn và tự điền đường dẫn file. Kết quả chỉ xác nhận luồng hiển thị và validation.
- Một lần chạy CLI `wpa3_personal.json` riêng mất 11,88 giây, gồm 2,98 giây nạp, 1.981 token vào và 675 token ra. ID và dữ liệu giữa mẫu GUI và mẫu CLI khác nhau.
- Sau kiểm thử, `ollama ps` báo 2,6 GB, 100% GPU và context 8192. Windows báo working set khoảng 788 MiB cho llama-server và 52 MiB cho tiến trình ollama. Tổng VRAM đang dùng trên toàn GPU là 4.535/6.144 MiB. Đây là số đo theo thời điểm, có thể gồm ứng dụng khác và chưa xác định đỉnh bộ nhớ riêng của model.
- Bộ pytest bật `SWA_QWEN_E2E=1` đạt 249 bài, bỏ qua 2 bài cần `COLLECTOR_TEST_CAPTURE`. Đợt này không dùng bản capture 13 AP của nhóm Collector. Số 991 token trên mẫu giả lập độc lập với ước lượng cũ 954 token trên 13 AP.

## Tái hiện

Sau khi [cài model và dependencies](AI_MODEL_GUIDE.md), chạy từ gốc repository. Chỉ cần cài `tokenizers` nếu dùng `--tokens`. Script tạo file mới và từ chối ghi đè.

~~~powershell
.\.venv\Scripts\python.exe -m pip install tokenizers==0.23.3
.\.venv\Scripts\python.exe -m scripts.benchmark_qwen --tokens --output .local/paired-run.jsonl
$env:SWA_QWEN_E2E = '1'
.\.venv\Scripts\python.exe -m pytest -q -rs
~~~

Lưu JSONL cục bộ để xem từng phản hồi. Kiểm tra `metrics`, `result`, `tokens` và `seconds` cho từng cặp. Không đưa capture, nhật ký riêng hay model vào Git.
