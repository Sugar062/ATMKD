# Báo cáo ổn định Passive và Connected Assessment

> Correction 2026-12-16: the historical assertion that RX URB exhaustion is the established root cause is withdrawn pending runtime proof. The later pool-recovery patch and CVE-2026-80947 are different fixes. See ghi chép điều tra cục bộ and ghi chép điều tra cục bộ. The old measurements below remain historical reports.

Nhánh `feature/advanced-passive`, HEAD `0e00d1a`, Ubuntu với kernel `7.0.0-44-generic`. Thiết bị TP-Link TL-WN722N dùng `rtl8xxxu`, trên `USB thử nghiệm`. Phạm vi RF của nghiệm thu là AP lab AP thử nghiệm. AP lab đổi sang kênh 1 / 2412 MHz trong lần kiểm tra ngày 2026-12-16; các số liệu cũ dùng 2462 MHz. Card `wlp2s0` giữ kết nối Internet.

## Kết luận

**NOT-READY.**

Passive và Connected hoạt động độc lập ổn định 5/5 lần trên thiết bị thật, nhưng chuyển đổi qua lại giữa hai chế độ vẫn hỏng không tất định. Ở chế độ Monitor, USB có lúc ngừng nhận mọi frame (RX delta 0, URB 0, dumpcap exit 0 với 0 gói) trong hàng chục giây đến vài phút, rồi tự phục hồi hoặc phục hồi sau USB reset. Nguyên nhân gốc đã xác định là lỗi driver `rtl8xxxu` (RX URB pool), không phải tầng ứng dụng; xem mục cập nhật bên dưới. Chưa có bản sửa tất định trong mã ứng dụng.

## Cập nhật điều tra 2026-12-16

AP lab được bật lại ở kênh 1 / 2412 MHz, cùng BSSID `BSSID đã ẩn`. Kiểm thử độc lập với ứng dụng (chỉ `iw`, `ip`, `tcpdump`, `nmcli`) cho kết quả:

- 5 chu kỳ Managed → Monitor → Managed: **2/5 chu kỳ nhận Beacon** (14 và 14 Beacon), **3/5 chu kỳ RX 0** (0 Beacon, RX delta 0, URB delta 0). Trong chu kỳ lỗi, interface vẫn `type monitor`, `UP`, đúng kênh 2412 MHz và đúng MAC.
- Khi RX 0, các cách phục hồi đều không tất định: retune cùng tần số/HT20/đổi kênh rồi quay lại → 0; xóa/tạo lại monitor interface → 0; unbind/rebind riêng interface USB → 0; USB reset → 0 ở một lần và 9 Beacon ở lần khác; reload module `rtl8xxxu` → 12 Beacon ở một lần và 0 ở lần khác.
- Nguyên nhân: `rtl8xxxu` giữ pool 32 RX URB. Lỗi completion tạm thời (EPROTO/EILSEQ/ETIME/EOVERFLOW/ECOMM/ENOSR) hoặc lỗi submit (ENOMEM/EAGAIN) làm giảm pool. Khi còn ≤8 URB, completion chỉ đưa request vào pending list mà không đạt ngưỡng schedule worker; không còn request in-flight và không có worker → RX dừng hẳn dù monitor mode vẫn đúng.
- Module `7.0.0-44-generic` chỉ có symbol cũ `rtl8xxxu_queue_rx_urb`, `rtl8xxxu_rx_urb_work`, `rtl8xxxu_submit_rx_urb`; không có error-list/retry path của bản vá upstream. Chuỗi `failed to requeue urb with error %i` khớp mã chưa vá. Kernel 7.0.0-44 chưa có series “wifi: rtl8xxxu: keep RX requests available across transient errors” (v4, 2026-09-21). Các CVE liên quan được vá trong 6.12.109+/6.18.50+/7.2.4+/7.3.6+/7.4-rc1.
- Kiểm tra một phiên Connected thật: kết quả `completed`, `verified`. Trước và sau giống nhau: USB Managed/disconnected, NM state 30, supplicant interface `disconnected`, không còn profile tạm, `wlp2s0` và default route/DNS không đổi. Journal ghi nhận deauth cục bộ và `supplicant interface state: completed -> disconnected`. Vậy NetworkManager/supplicant giải phóng USB đúng; đây không phải nguyên nhân.
- Không sửa mã ứng dụng, không thêm retry/timeout để che lỗi, không thay kernel/driver.

**Đề xuất:** dùng kernel Ubuntu có bản vá `rtl8xxxu` RX URB (7.3.6+/7.4+ hoặc bản backport tương đương) hoặc adapter USB khác có driver không bị lỗi này. Việc đổi kernel cần sự đồng ý của người dùng. Sau khi có bản vá, chạy lại 3 chu kỳ P→C→P, 3 chu kỳ C→P→C và toàn bộ ma trận nghiệm thu.

Nguồn: [patch series v4](https://patchew.org/linux/20260921-codex-rtl-rx-v3-submit-v4-0-eeb09fe8f791@khu.ac.kr/), [CVE-2026-80947](https://www.cve.org/CVERecord?id=CVE-2026-80947), [EUVD-2026-139360](https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-139360).

## Chẩn đoán và phạm vi kết luận

Hồ sơ lỗi và log trước sửa ghi nhận các lần Monitor Mode đã được xác minh ở đúng PHY/tần số nhưng dumpcap trả mã 0 với 0 packet khớp Beacon và USB RX delta 0. Bước giảm định danh nhận phần đầu stream nhưng không có packet để xử lý. Lượt thu chính chưa bắt đầu. Ở một phiên của đúng BSSID, Connected vẫn hoàn tất sau khi helper xác nhận Managed. Log kernel lịch sử ghi nhận USB đã xác thực và liên kết ở lượt Managed đó. Một hồ sơ Passive cũ của cùng BSSID có 520 frame ở 2462 MHz.

Đã tái hiện RX delta 0 và 0 target Beacon ở lần kiểm tra đầu của Collector cũ trong một lần chạy baseline. Lần thử tiếp theo trong cùng phiên nhận frame. Ở phép thử hệ thống song song trên Monitor Mode, tcpdump độc lập đếm 9 Beacon và dumpcap đếm 11 Beacon ở cấu hình ban đầu. Khi cấu hình lại USB Monitor với `otherbss`, mỗi công cụ đạt giới hạn 30 Beacon. Bảng A/B độc lập sau đó cho thấy cả biến thể legacy, candidate (`otherbss`), HT20 và fresh VIF đều có lần RX 0; fresh VIF có RX 4/4 lần trong chuỗi A/B nhưng lại có 0 trong một lần của phép thử adaptive. Do đó không thể quy kết lỗi chỉ do thiếu cờ `otherbss`.

Điểm lỗi đã xác định là **đường nhận Monitor của USB trước khi Collector có packet để xử lý**. Chưa xác định được trạng thái nội bộ cụ thể trong kernel, firmware hoặc đường RF gây ra hiện tượng. Mã nguồn mac80211 cho thấy cấu hình monitor mặc định có thể gồm cả CONTROL và OTHER_BSS. Do đó việc đặt `otherbss` tường minh thay đổi tập cờ nhận, và dữ liệu đo được dùng để đánh giá hiệu quả thực tế thay vì quy kết mặc định cũ thiếu cờ đó. [Tài liệu Linux Wireless cho iw](https://wireless.docs.kernel.org/en/latest/en/users/documentation/iw.html#monitor-flags-possible), [mac80211 iface.c](https://code.googlesource.com/linux/torvalds/linux/+/5d144c294ae21c1bfb275ba06ec73c2d1ab7cf92/net/mac80211/iface.c), [hướng dẫn Wireshark dumpcap](https://www.wireshark.org/docs/man-pages/dumpcap.html).

- Tên hồ sơ, mật khẩu, schema, RAG và xử lý metadata đều ở phía sau lỗi readiness quan sát được.
- Dumpcap đã mở radiotap và báo exit 0. Lượt thử độc lập nhận Beacon với cùng BSSID. Bộ lọc Level 2 chỉ chạy ở lượt thu chính. Những lượt có RX hợp lệ đã tạo PCAPNG và JSON nhất quán.
- NetworkManager đã trả USB về Managed và script xác nhận card rời ngắt kết nối. Việc khôi phục và xác thực USB trong một lượt khác không chứng minh nguyên nhân của hàng đợi RX Monitor bị ngắt.
- Kernel log không ghi lỗi USB/reset trong các khoảng RX 0; `/sys/bus/usb/devices/1-1/power/control` là `on`, power save của interface là `off`.
- Đối chiếu Git cho thấy `136f0aa` có probe Beacon trên đĩa và một lần tái khởi tạo theo điều kiện RX, `6036955` đưa recovery vào một phiên Polkit, `0e00d1a` giữ cơ chế đó. Level 2 hiện dùng dumpcap pipe và bộ giảm dữ liệu. Các mốc trên đều chưa đặt cờ monitor tường minh theo cách của bản sửa này.

## Các lỗi đã sửa

- [Helper monitor](../scripts/linux_monitor_helper.py) đặt `iw dev … set monitor otherbss` trên USB đã kiểm tra. Đã cập nhật bản root-owned cục bộ tại `/usr/local/lib/secure-wave/linux_monitor_helper.py`. Bộ lọc theo BSSID và bộ giảm dữ liệu Level 2 giữ nguyên.
- Trước đây helper khóa giai đoạn Monitor. Sau khi helper trả USB về Managed, còn một khoảng trống trước và trong lúc worker Connected chạy mà một cửa sổ ứng dụng khác cùng tài khoản có thể thử dùng interface. Bản sửa giữ một lease theo interface trong suốt Passive → Managed → Connected → cleanup. Capture thủ công và worker Connected dùng cùng lease. Các tiến trình khác trong cùng tài khoản bị từ chối khi USB đang bận; lỗi hay hủy giải phóng khóa. Helper root vẫn có khóa monitor riêng và vẫn xác minh identity, PHY, trạng thái và tần số. Số lần thử lại và timeout giữ nguyên.
- [Lease dùng chung](../collector/usb_session.py), [Collector](../collector/live.py), [worker Connected](../collector/connected.py) và [workflow](../application/wifi_evidence/workflow.py) dùng khóa theo interface. Phân tích AI nếu được yêu cầu diễn ra sau khi giải phóng khóa.
- Staging và Failed Assessment giữ hoạt động: mọi thất bại/hủy được đưa vào `Failed_Assessments` với `failure.json`, hồ sơ đầy đủ có đúng 6 tệp, Connected-only Partial có 5 JSON và không tạo PCAPNG giả.
- [Test helper](../tests/test_linux_collector.py) xác minh cấu hình nhận và khôi phục. [Test lease](../tests/test_usb_session.py) kiểm thử hai worker, hai tiến trình và giải phóng khóa khi hủy. Không sửa Knowledge Base, RAG, schema hoặc Provider Interface trong đợt này.

## Kết quả kiểm thử thiết bị thật

Tất cả lượt dùng AP lab AP thử nghiệm, 2462 MHz, chỉ USB rời. Mật khẩu nhập qua hộp thoại desktop, không lưu vào mã nguồn, log, Assessment hay tham số tiến trình. Mỗi lượt lưu trong thư mục tạm riêng ngoài Assessment History. Các lượt ngoài GUI dùng helper của ứng dụng và quyền sudo đã có sẵn; hộp thoại Polkit thật không được đo trong ma trận. Không gọi AI API.

### Passive liên tiếp (candidate có `otherbss`)

| Lượt | Kết quả | Frame | USB restored | Card tích hợp/DNS/route không đổi |
|---|---|---|---|---|
| 1 | full, 6 tệp | 64 | có | có |
| 2 | full, 6 tệp | 65 | có | có |
| 3 | full, 6 tệp | 61 | có | có |
| 4 | full, 6 tệp | 66 | có | có |
| 5 | full, 6 tệp | 58 | có | có |

**Tỷ lệ Passive độc lập: 5/5 = 100%.** Baseline trước bản sửa cũng 3/3 full (64, 64, 61 frame). Mỗi hồ sơ được kiểm đúng 6 tệp, SHA-256 capture khớp manifest, AI Input khớp Compact Evidence + Retrieved Knowledge và hợp lệ theo schema.

### Connected liên tiếp

| Lượt | Kết quả | Frame | Outcome | Tệp | USB restored | Card tích hợp không đổi |
|---|---|---|---|---|---|---|
| 1 | full | 70 | verified | 6 | có | có |
| 2 | full | 63 | verified | 6 | có | có |
| 3 | full | 72 | verified | 6 | có | có |
| 4 | full | 64 | verified | 6 | có | có |
| 5 | full | 74 | verified | 6 | có | có |

**Tỷ lệ Connected độc lập: 5/5 = 100%.** Ba lượt Connected bù sau các phiên lỗi cũng full 3/3 (17, 78, 67 frame, `verified`).

### Chuyển chế độ P → C → P

| Chu kỳ | Bước | Kết quả |
|---|---|---|
| 1 | P / C / P | full 60 / full 57 / full 72 |
| 2 | P / C / P | **failed** `NO_EVIDENCE ... RX deltas: 0, 0, 0` / **failed** BSSID không có trong USB cache / full 62 |
| 3 | P / C / P | full 59 / full 56 / full 63 |

**2/3 chu kỳ đủ cả 3 bước; 7/9 lượt full.**

### Chuyển chế độ C → P → C

| Chu kỳ | Bước | Kết quả |
|---|---|---|
| 1 | C / P / C | full 69 / **failed** `NO_EVIDENCE ... RX deltas: 0, 0, 0` / **failed** BSSID không có trong USB cache |
| 2 | C / P / C | partial Connected-only (0 frame, `verified`) / **failed** `NO_EVIDENCE` / **failed** BSSID không có trong USB cache |
| 3 | C / P / C | partial Connected-only (0 frame, `verified`) / full 71 / partial (76 frame, `ap_unavailable`) |

**0/3 chu kỳ đủ cả 3 bước full; 2/9 lượt full.** Các Connected-only partial hợp lệ về cấu trúc (5 JSON, không PCAPNG giả) nhưng cho thấy Passive thất bại ngầm khi bắt đầu chu kỳ.

### Hủy và phục hồi

- Hủy Passive giữa lúc thu: `cancelled`, không tạo hồ sơ hoàn chỉnh, USB restored.
- Hủy Connected giữa chừng: `cancelled`, USB restored; thao tác hủy xảy ra trước khi thấy liên kết.
- Lỗi cưỡng bức dumpcap: thất bại sạch với `failure.json`, USB restored.
- Phục hồi sau phiên thất bại: phiên lỗi thứ nhất được lưu vào `Failed_Assessments`; phiên kế tiếp full 57 frame. Sau các lỗi ma trận, 3 Connected bù đều full.

### Bằng chứng cơ chế lỗi

- **Observer:** 14/18 lần đo monitor kéo dài 3–4 giây có RX 0 và 0 Beacon, kể cả chuỗi liên tiếp từ 23:16:29 đến 23:18:02; sau đó có lần nhận 124 RX / 22 Beacon.
- **Adaptive:** 2/3 lần đầu nhận 22 Beacon (RX ~77–96); lần 3 RX 0, thử retune HT20 và tạo monitor VIF mới trên cùng PHY đều vẫn 0; cleanup và khôi phục vẫn đúng.
- **A/B độc lập:** 16 lượt legacy/candidate/HT20/fresh VIF; có 5 lượt RX 0 (legacy 3, candidate 2, HT20 1, fresh VIF 0). Fresh VIF phục hồi RX trong cả 4 lượt xuất hiện nhưng không tất định theo adaptive test.
- **USB reset:** mẫu đầu RX 0 → `usbreset` exit 0 ("Resetting 802.11n NIC ... ok") → các mẫu sau nhận 22 Beacon (RX 40/28/41), mẫu 4 lại RX 0, mẫu 5 lại nhận 22 Beacon. Khôi phục và tích hợp card vẫn đúng sau mọi mẫu.
- **A/B hệ thống:** tcpdump và dumpcap độc lập cùng nhận Beacon khi RX hoạt động; dumpcap vẫn exit 0 với 0 gói khi RX 0. Lỗi nằm ở nguồn frame trước Collector, không phải bộ lọc BSSID hay bộ giảm dữ liệu.

## Regression tests

- Lệnh: `.venv/bin/python -m pytest -q` trên toàn bộ suite hiện có.
- Kết quả: **392 passed, 3 skipped** (395 test thu thập được; bao gồm toàn bộ 393 test nền và các test mới của phiên trước như `test_usb_session.py`, `test_advanced_passive.py`, `test_connected_assessment.py`, `test_connected_partial.py`).
- 3 test skip là test tùy chọn cần capture thật qua `COLLECTOR_TEST_CAPTURE` hoặc capture được cấp phép (`test_wifi_capture_regression.py` ×2, `test_unified_security_pipeline.py` ×1). Không test nào bị xóa hay vô hiệu hóa.
- Đây là automated tests, không thay thế kết quả thiết bị thật ở trên.

## Trạng thái thiết bị sau kiểm thử

- USB `USB thử nghiệm`: `type managed`, `Not connected.`, NetworkManager state `disconnected`.
- Card tích hợp `wlp2s0`: connected, địa chỉ liên kết giữ nguyên qua mọi lượt; default route IPv4 qua `wlp2s0`, IPv6/DNS không đổi theo kiểm tra từng lượt.
- Không còn tiến trình `dumpcap` hay `linux_monitor_helper.py` chạy nền.

## Toàn vẹn dữ liệu Assessment cũ

Chỉ đọc và băm, không sửa/xóa/đổi tên/di chuyển bất kỳ hồ sơ nào. Không có danh sách hash của phiên trước trong repo; đã tạo bản tổng hợp mới sau khi khôi phục:

| Vị trí | Số tệp | Tree SHA-256 | Mtime mới nhất |
|---|---|---|---|
| `Documents/Secure-Wave-Analyzer/Assessments` | 87 | `335ccae21e7990ca13d366747c3cef035aeeb84eb96bcf60fe281e2d4f8dfe7e` | 2026-12-15 23:05 |
| `Kho legacy cục bộ` | 68 | `19e30e5fae6a485bbefd3ee92523296e14910e89292793f8d1bf4aa646f84990` | 2026-12-15 20:57 |
| `Desktop/WiFi_Assessments (2)/assessments` | 68 | như trên | 2026-12-15 20:57 |
| `Desktop/WiFi_Assessments (3)/assessments` | 68 | như trên | 2026-12-15 20:57 |
| `Desktop/WiFi_Assessments (4)/assessments` | 68 | như trên | 2026-12-15 20:57 |

Mtime mới nhất đều trước khi phiên hiện tại bắt đầu (2026-12-15 23:27). Không sửa Knowledge Base, RAG, AI Schema hay rubric ngoài các thay đổi Connected/Passive đã có từ phiên trước. Không gọi AI API, không training, không thay đổi dataset cũ, không commit/push/merge.

## Vấn đề còn tồn tại

1. Lỗi RX Monitor ngắt quãng trên `rtl8xxxu` vẫn tái hiện sau bản sửa `otherbss` và lease; chưa tìm được nguyên nhân tất định ở mức driver/firmware/RF và chưa có bản sửa tất định.
2. Ma trận chuyển chế độ chưa đạt: P→C→P chỉ 2/3 chu kỳ và C→P→C 0/3 chu kỳ đủ cả 3 bước.
3. Cache scan của NMCLI sau khi rời Monitor có lúc không thấy BSSID mục tiêu ở 2462 MHz, dẫn đến lỗi tiền kiểm Connected; hiện tượng này đi kèm thời điểm USB không nhận frame.
4. Ma trận dùng sudo có sẵn thay cho hộp thoại Polkit tương tác; trải nghiệm Polkit một phiên và cleanup chỉ được kiểm bằng regression test.

## Điều kiện để chuyển sang READY

Cần xác định và sửa nguyên nhân tia RX Monitor bị dừng trên USB `rtl8xxxu` (hoặc cơ chế phát hiện/tái tạo đường nhận có bằng chứng tất định), sau đó chạy lại toàn bộ ma trận 3 chu kỳ P→C→P, 3 chu kỳ C→P→C, hủy và phục hồi trên thiết bị thật.
