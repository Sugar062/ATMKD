# Báo cáo kiểm thử

## Linux Collector — đợt kiểm thử 2026-12-15

Môi trường thực thi: Windows host; Python 3.12.13 trong `.venv-phase0`, TShark cài trên host. `.venv` cũ Python 3.11 thiếu jsonschema nên lần chạy bằng môi trường đó lỗi collection; chuyển sang môi trường 3.12 có đủ dependency. Không coi lần lỗi dependency là kiểm thử ứng dụng thành công.

| Hạng mục | Kết quả | Bằng chứng / giới hạn |
|---|---|---|
| Baseline sau thay đổi ban đầu | PASS | 230 passed, 2 skipped khi chưa bật capture regression |
| Parser/monitor/process/quality/bundle Linux | MOCK PASS | 42 synthetic tests trong test_linux_collector.py; không gọi iw/ip thật |
| GUI Windows với backend Linux giả lập | MOCK PASS | Adapter → scan/search/sort → target → capture → Full/Compact/Knowledge → AI_NOT_CONFIGURED → bundle; close đợi cleanup |
| Existing Tk GUI, SQLite, rules, import, AI contract, reports | PASS | Chạy trong full suite; không gọi model thật |
| Real local PCAPNG regression | PASS | D:/WiFi_Development/wifi_test.pcapng; original SHA256 được kiểm tra trước/sau, file không sửa/upload |
| Reference capture counts | PASS | 2825 frames; 2472 management, 257 control, 96 data; 13 BSSID |
| Full/anonymized/Compact schemas, retrieval, unconfigured AI | PASS | Kiểm tra mọi AP trong capture thật, giữ reference feature assertions có sẵn |
| Python compileall | PASS | collector/processing/application/gui/src/scripts/tests |
| Bash syntax | PASS | bash -n bằng MSYS Bash trên Windows; không chạy apt/system changes |
| Diff whitespace | PASS | git diff --check với cr-at-eol cho các file CRLF có từ baseline |
| Setup apt/pip và quyền Ubuntu | NOT TESTED | Script syntax được kiểm tra; cần Ubuntu desktop thật |
| iw/sysfs/nmcli Linux thật, Polkit/dumpcap lease | BLOCKED | Host hiện tại là Windows, không có native Ubuntu hardware session |
| TP-Link monitor/radiotap/live/restoration/unplug | NOT TESTED | Phải chạy UBUNTU_HARDWARE_TEST.md; không tuyên bố PASS |
| Qwen/Ollama/inference | NOT TESTED | Ngoài scope; branch AI không merge |

Test mock bao phủ: parse iw interface/modes/channels và sysfs USB; SSID Unicode/hidden/escaped, BSSID separation/flags; malformed scan; explicit interface; cancellation; safe bounded beacon filter; từ chối connected/routed/shared PHY/mode/capability/channel; restore khi từng bước setup lỗi, xác minh mode lỗi và identity thay đổi; không restore vào replacement card; normal/stop/cancel/dumpcap/lease error releases; evidence readiness không dựa riêng count; export schemas/anonymization/no overwrite; empty/Ethernet capture rejection. Đây là kiểm tra logic và synthetic output, chưa xác nhận command output/driver behavior trên máy thật.

Lệnh full suite Windows (không thay file gốc):

```powershell
$env:COLLECTOR_TEST_CAPTURE = 'D:/WiFi_Development/wifi_test.pcapng'
.\.venv-phase0\Scripts\python.exe -m pytest -q
```

Full suite cuối: **276 passed, 0 failed, 0 skipped** trong 11.67s, 44 tests tăng so với baseline 232 (42 tests Linux logic + 2 GUI tests). Bản source sạch được xuất bằng `git checkout-index --all --prefix=.local/linux-clean-20261215/`, chạy cùng full suite từ thư mục đó: **276 passed trong 14.48s**, không phụ thuộc untracked source của workspace. Đây là clean staged-source check, không giả gọi là network clean clone. Cả hai lần đều bật real-capture regression; file gốc được giữ nguyên.

Rà soát pre-commit: parse AST 141 Python tracked files ban đầu và compileall cả module mới; Bash syntax hai script riêng biệt; staged diff whitespace sạch với CRLF baseline; 0 tracked raw PCAP/PCAPNG/model weights/venv. Không có thay đổi ở contracts/, ai_core/ hoặc knowledge_base/. Danh sách commit gồm 29 source/test/script/document files, không có capture hoặc credentials.

Các số liệu 232 tests phía dưới là lịch sử baseline offline Collector.

## Kết quả trên branch hiện tại

- **PASS** Secure Wave Analyzer và các test bổ sung, 232 passed, 0 failed. Python 3.12, TShark trên Windows.
- **PASS** Capture tham chiếu có 2.825 frame, Management 2.472, Control 257, Data 96. Số lượng subtype Beacon 2.210, Probe Response 253, Probe Request 9, ACK 253, RTS 4, Data 78, Null Data 10, QoS Null 8. Phát hiện 13 AP.
- **PASS** Full Evidence và bản ẩn danh khớp schema cho cả 13 AP. Compact schema, retrieval và AI_NOT_CONFIGURED cũng được xác thực cho từng AP.
- **PASS** Regression AP được tìm theo đặc trưng, không hardcode trong pipeline. AP có 464 frame, 345 Beacon, 36 Probe Response, 75 Protected, 28 Retry, CCMP-128, AKM PSK/FT-PSK, MFPC=false, MFPR=false, WPS advertisement=true. Không quan sát Authentication/Association.
- **PASS** Hash capture gốc không thay đổi sau xử lý.
- **PASS** Bộ ví dụ compact synthetic khớp schema. Output contract, assessment ID và Evidence ID/Knowledge ID được kiểm tra. ID không tồn tại bị từ chối.
- **PASS** Tkinter test điều hướng qua trang Capture Evidence.

## Kích thước Compact

Trên 13 AP, kích thước Compact JSON trung vị là 3.816 byte. Ước lượng theo ký tự chia 4 là 954 token. Full JSON giảm 53,69% đến 81,10% tùy AP. Chưa có tokenizer Qwen nên token count chỉ là ước lượng.

## Chưa kiểm thử

- **NOT TESTED** Linux Live Capture/monitor mode và phần cứng Ubuntu từ phiên Windows. Import capture offline đã được xác minh.
- **NOT TESTED** Inference bằng Qwen hoặc provider thật. Repository chưa có model/provider.

## Phạm vi xác minh

Đã chạy regression tích hợp thay cho bộ độc lập. Smoke test Tkinter mở Dashboard và Capture Evidence, nhập PCAPNG, chọn AP, xem Compact và Knowledge, chạy khi thiếu provider và mock timeout trên worker, xuất và validate JSON ẩn danh. Đường dẫn hộp thoại được tự động cung cấp. Chưa thử riêng file PCAP cổ điển.

Knowledge UTF-8 nén khoảng trắng trên 13 AP có trung vị 5.906 byte, tính riêng với Compact. Ước lượng 954 token chưa gồm Knowledge hay prompt.
