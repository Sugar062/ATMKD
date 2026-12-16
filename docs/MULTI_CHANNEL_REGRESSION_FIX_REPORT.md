# Multi-channel recovery fix — 2026-12-16

**Bản sửa nhỏ đã triển khai; nghiệm thu ban đầu trên channel 1/8/11 đạt. Collector tổng thể vẫn NOT-READY.** Phạm vi chỉ 2.4 GHz hiện có; không xây dựng Multi-Band, Scanner hay Collector mới.

## Nguyên nhân đã xác minh và giới hạn kết luận

So sánh working tree với `b564000`, `6036955`, `136f0aa`, `c7dbb65` bằng diff/log/show, không checkout/reset/stash. Không tìm thấy whitelist channel 8, default 2447, sai mapping hoặc reuse frequency AP khác trong đường cấu hình. BSSID/frequency từ scan và hint gắn identity đi vào helper đúng; phiên helper cài đặt ban đầu khớp mã nguồn SHA `6e7306ceefab75d24fae2dce5e93b98b7354a6a0201a52ec605520c3bf38416f`.

Probe độc lập bỏ qua GUI/cache/Assessment tái hiện: OS báo đúng frequency trên cả13 channel, nhưng ban đầu chỉ8 có RX (+125/46 Beacon). Trình tự `set type monitor` cũ trước Recovery cũng RX0 trên1/11, nhận trên8. Vì vậy chưa xác định được commit gây regression; rollback Scanner hoặc toàn bộ Lifecycle không có căn cứ. Chưa chứng minh nguyên nhân nội bộ driver/firmware.

Hai điểm thiếu trong integration hiện tại được xử lý:

1. Level 1 chỉ tái nhập Monitor trên cùng VIF, không luôn giải phóng trạng thái RX sau Connected. Tái tạo đúng VIF bằng Level 2 hiện có đã cho phép nhận trên nhiều channel ngoài8, dù chưa tất định.
2. Readiness phụ thuộc socket capture lọc riêng target, khác đường kiểm tra Beacon metadata chung đã nhận frame trên toàn bộ frequency. Trong đối chứng cùng Monitor, TShark thấy16 Beacon target11 rồi Collector nhận target; thử bỏ `-p` riêng không giải quyết được RX0. Kết quả không chứng minh libpcap/driver có lỗi nào cụ thể, nhưng cho phép tái sử dụng đường metadata chung để đo RX/target độc lập với main capture.

Bản trung gian chỉ thêm automatic VIF recreation vẫn **thất bại** C8→P11 [0,0,0]. Bản cuối kết hợp metadata readiness và bounded recreation đã cứu đúng nhánh C8→P11: [0,0,116],25 Beacon target, main capture323frame/6file. Đây là một lần recovery thật thành công, không phải bằng chứng mọi lần sau đều thành công hoặc đã sửa triệt để driver.

## File/hàm đã sửa và flow cuối

- `collector/live.py`: `_metadata_probe` nhận tùy chọn BSSID; TShark chỉ xuất `wlan.bssid` và `radiotap.channel.freq`, BPF chỉ Beacon. Generic check giữ128 frame; targeted check dùng giới hạn20000 frame/5 giây sẵn có của readiness để không kết thúc trước khi thấy target. Chỉ đếm BSSID đúng và frequency đúng; không lưu diagnostic PCAP/Assessment. `_capture_session` tái sử dụng probe này và ghi frequency/BSSID/session ID vào diagnostics.
- Cùng `_capture_session`: **initial → L1 soft restart → một lần Level 2 VIF recreation cuối**, trong tổng3 checks cũ, chỉ cho RXdelta0 và USB2357:010c/rtl8xxxu đã đo. Adapter khác giữ chính sáchL1. RX-positive/no-target hoặc counter unavailable không tự nâng Level 2. Không thêm sleep/retry/reset/reload.
- `scripts/linux_monitor_helper.py`, `lease`: cho phép lệnh `I` hiện có trong Assessment lease một lần sau soft recovery. Trước recreation vẫn kiểm USB identity/singlePHY/original snapshot, idle NM/supplicant, không profile tạm/capture cạnh tranh. Không hardcode PHY/ifindex. Readback Monitor/frequency và capability check hiện có giữ nguyên; cleanup xác minh sau recreation.
- `tests/test_multi_channel_recovery.py` mới; cập nhật `tests/test_linux_collector.py`, `tests/test_adapter_recovery.py`, `tests/test_scan_target_fix.py` để kiểm metadata-readiness riêng và main capture riêng, giữ nguyên các testcase lỗi/cancel/cleanup.

Flow: selected BSSID/frequency → bounded target verification → helper Monitor/current frequency/readback → metadata RX+target Beacon → bounded recovery nếu RX0 → **giữ helper, USB lock và Monitor vừa verified** → main capture60 s → pipeline/gate cũ → cleanup. Không Scan/Managed giữa recovery thành công và main capture. Khi VIF được tạo lại, identity/PHY được xác minh lại; tên interface giữ, ifindex không cache. Scan Networks/Connected backend không bị thiết kế lại, không có giới hạn channel 8 cho Connected.

Helper đã cập nhật qua cơ chế `install -o root -g root -m0644` hiện có, source/installed cùng SHA `171026ccb9478e5f47062171b2487f460700c32b18fae8ea144058cfb844ee10`. GUI user bình thường, Polkit giữ nguyên; không credential trong chat/file/log/argv, không sudoers bypass.

## Ma trận reception toàn bộ frequency hợp lệ

Kernel7.0.0-44-generic, USB2357:010c/rtl8xxxu/USB thử nghiệm. PHY lấy động;13 frequency enabled, Monitor được quảng bá. Không đổi regulatory domain. Đây là generic Beacon metadata, không phải13Assessment và không thay chứng cứ target-specific. Cột actual là OSreadback; metadata Beacon phải khớp frequency, không phải phép đo RF độc lập.

| Channel | Requested MHz | Actual MHz | RX delta từng check | Beacon ở check thành công | Result |
|---|---:|---:|---|---:|---|
| 1 | 2412 | 2412 | 93 | 61 | PASS |
| 2 | 2417 | 2417 | 66 | 47 | PASS |
| 3 | 2422 | 2422 | 42 | 38 | PASS |
| 4 | 2427 | 2427 | 50 | 38 | PASS |
| 5 | 2432 | 2432 | 112 | 88 | PASS |
| 6 | 2437 | 2437 | 184 | 128 | PASS |
| 7 | 2442 | 2442 | 190 | 128 | PASS |
| 8 | 2447 | 2447 | 112 | 84 | PASS |
| 9 | 2452 | 2452 | 0, 144 | 117 | PASS |
| 10 | 2457 | 2457 | 165 | 128 | PASS |
| 11 | 2462 | 2462 | 0, 158 | 105 | PASS |
| 12 | 2467 | 2467 | 0, 197 | 92 | PASS |
| 13 | 2472 | 2472 | 95 | 69 | PASS |

2484/channel 14: PHY disabled, không cấu hình/không capture. Các row0 trong sweep ban đầu không có nguồn phát được xác nhận không bị coi là hardware failure. Sweep cuối có Beacon thật trên từng frequency nên cả13row trên được đánh PASS. Generic metadata path không đổi khi bổ sung bộ lọc BSSID vào bản cuối.

Switch test trước sửa bao phủ cả13 frequency trong cùng Monitor, thấp→cao, thấp↔cao, liền kề và quay lại: OSđổi đúng nhưng chỉ8 cóRX trong trạng thái lúc đó. Sweep production cuối bao phủ từng frequency qua lease/cleanup/recovery hiện có;9/11/12 cần một soft restart. Workflow GUI cuối kiểm chuỗi8→11→1, có một Level 2 thật. Không triển khai channel hopping trong Assessment.

## GUI / Assessment thật, giữ cả thất bại

GUI chạy `bash scripts/run_ubuntu.sh` bằng user; helper qua pkexec/Polkit, không sudo RF wrapper. Independent probes dùng quyền quản trị riêng được ghi rõ, không dùng chúng thay nghiệm thuGUI. User nhập Wi-Fi trực tiếp cho Connected; chỉ Connected với AP thử nghiệm/BSSID đã ẩn/2447. User cho phép Passive ở các channel khác. Không reset/reload/replug giữa các Assessment; GUI nạp lại một lần khi idle để nhận code readiness cuối, không phải recovery bắt buộc.

| Folder | Channel/MHz | Target frames | Kết quả |
|---|---|---:|---|
| Phiên thử nghiệm | 11 / 2462 | 384 | Complete |
| Phiên thử nghiệm | 1 / 2412 | 368 | Complete |
| Phiên thử nghiệm | 6 / 2437 | 392 | Complete |
| Phiên thử nghiệm | 8 / 2447 | 262 | Complete; Connected verified |
| Phiên thử nghiệm | 8 / 2447 | 269 | Complete; Connected verified |
| Phiên thử nghiệm | 11 / 2462 | 323 | Complete |
| Phiên thử nghiệm | 1 / 2412 | 132 | Complete |

Giữ nguyên failed attempt `Phiên thử nghiệm`: bản trung gian C8→P11, L1/L1/L2 vẫn0/0/0, main capture không bắt đầu, không manifest Complete/PCAP giả. Bản cuối là Connected09:37 → Passive11 09:38 → Passive1 09:41; **3/3 complete**, Connected verified, recovery thật1/1 trường hợp RX0 trong ba lượt cuối (mẫu rất nhỏ). Các Passive11/1/6 trước đó cũng complete, nhưng không được gán nhầm cho bản readiness cuối.

Cả **7 bundle complete mới** đã đọc lại qua output/AI-input validators hiện có và inventory sáufile; đúng PCAP target/channel/frequency/provenance/hash. Complete/explicitPartial/QualityGate không nới lỏng; không sửa schema, Evidence processing, KB/RAG/AI, History, Import/Export. Không test Connected ngoài8 do không có credential/AP test phù hợp; code không giới hạn điều đó.

## Regression, bảo toàn và trạng thái cuối

- **506 passed,3 skipped** (baseline462/3):44cases mới tham số hóa trên toàn bộ fixture13 frequency, gồm helper arguments, current-frequency recovery, consecutive assessments, actual mismatch, disabled/unsupported, BSSID/frequency metadata filtering, same-session capture và guard RX/scope. Tests cũ không xóa/disable; mocks cập nhật theo boundary metadata/main capture.
- **770/770 Assessment files tồn tại đầu task giữ nguyên SHA-256**; thay đổi source ngoài phạm vi khớp snapshot. Không commit/push/merge. Branch feature/advanced-passive/HEADb564000 không đổi.
- USB cuối Managed, NM-managed yes/state 30, supplicant disconnected,0 profile tạm, khóa có thể acquire/release; không helper/tshark/dumpcap còn chạy. GUI idle bản cuối. Route4/route6/DNS khớp baseline, không cấu hình wlp2s0. Không đổi kernel/driver/firmware/regulatory/router.
- Private evidence ghi chép cục bộ: before/after/source hashes, initial.patch/Git comparisons, independent/switch/old-init/recreation/flag/backendA-B probes, production-matrix.json, hardware-sessions.json, GUI logs, validation.json, preservation.json, regression.log.

**Đã khôi phục khả năng Assessment nhiều channel trong kiểm thử giới hạn và phục hồi một lỗi RX0 thật bằng bản cuối. Collector tổng thể vẫn NOT-READY.** Chưa chứng minh root cause driver/firmware, độ bền nhiều chu kỳ hoặc Level 2 trên adapter khác. Không biến7 bundle thành lời bảo đảm mọi AP/channel luôn thành công; không tiếp tục thêm retry/cooldown tùy tiện.
