# Recover Adapter — triển khai và kiểm chứng

Nhánh `feature/advanced-passive`, HEAD `b564000`. Giữ Managed-first; không nghiên cứu driver, thử cooldown, triển khai Monitor-first/Batch hoặc commit/push/merge.

**Recover Adapter: đã triển khai, kiểm chứng ban đầu Level 1 trên thiết bị thật. Chưa nghiệm thu đầy đủ Level 2 và Polkit GUI. Collector tổng thể vẫn NOT-READY.** Không tuyên bố đã sửa driver hoặc lần Monitor tiếp theo chắc chắn nhận frame.

## Files và giao diện

- `collector/recovery.py`: entry point thủ công, xác minh USB đang chọn, khóa chung, diagnostics riêng và phân loại failure.
- `collector/live.py`: dùng lại helper/session hiện có cho kiểm RX không tạo Assessment; automatic recovery giữ nguyên tối đa hai restart, thêm trạng thái và diagnostics. Counter reset được ghi unavailable; missing AP/channel change có thông báo riêng. Kiểm helper root-owned trước recovery; Cancel và chờ quyền có cleanup giới hạn.
- `scripts/linux_monitor_helper.py`: protocol `--recover-v1`, kiểm idle NM/supplicant/profile/capture, Level 2 tạo lại đúng VIF trên PHY đã xác minh và rollback có giới hạn.
- `gui/pages/scanner.py`: Recover Adapter cạnh Refresh Adapters, Adapter Status, worker/cancel hiện tại, khóa nút và selector khi busy; gợi ý Recover Adapter nếu automatic RX recovery hết lượt. Assessment Status tách Adapter Status; Connected-only Partial vẫn được báo rõ.
- `tests/test_adapter_recovery.py`: 23 ca phần mềm mới. Không xóa/sửa test để che failure.
- Báo cáo này và checkpoint `docs/USB_COOLDOWN_PROGRESS.md`.

Các thay đổi chưa commit từ phiên trước được giữ nguyên. Các file cũ ngoài ba source file chủ đích chỉnh sửa và checkpoint được so sánh hash với snapshot đầu phiên, không thay đổi. Không sửa Evidence Processing, KB, RAG, AI contracts/schema/provider/validator, History, Import/Export hoặc Connected Evidence.

GUI dùng `Page.run`/`Worker` hiện có, không chạy recovery trên Tk thread. Nút chỉ áp dụng USB monitor-capable đang chọn, bị disable khi global job đang chạy hoặc USB không hợp lệ. Backend/root kiểm lại identity và lock trước mutation; thao tác từ process khác bị từ chối qua cùng `exclusive_usb` của Scanner/Passive/Connected.

## Flow thực tế

Manual: acquire khóa → discover/so khớp device path, PHY, MAC và bus USB → xác minh AP/BSSID/frequency qua scan → một helper Polkit → kiểm NM idle, supplicant disconnected/absent, không profile Assessment của USB, không packet capture cạnh tranh → khởi tạo Monitor → kiểm Beacon/RX → tối đa soft restart → nếu vẫn RX **0**, một lần tạo lại VIF → kiểm Beacon/RX → restore Managed và ownership ban đầu → xác minh disconnected/cleanup → nhả khóa → kết quả GUI.

Không chọn AP: dùng scan để chọn một Beacon candidate trên frequency được PHY cho phép; vẫn chỉ kiểm metadata Beacon bằng reducer hiện có, không ghi PCAP chẩn đoán hoặc tạo Assessment. Nếu không có candidate, báo unavailable; không escalation phần cứng vì thiếu AP. Nhánh này đã kiểm logic/phần mềm, chưa kiểm RF trên các AP ngoài AP được phép.

### Các cấp

| Cấp | Triển khai | Giới hạn |
| --- | --- | --- |
| Level 1 | Monitor check và Managed→Monitor qua `R`/`A` trong helper hiện có | Đã thấy RX 0 rồi phục hồi thật ở lần thứ hai |
| Level 2 | Xóa/tạo lại **interface được chọn**, trên cùng single-interface USB PHY, giữ MAC/name, không hardcode PHY/ifindex | Chỉ manual, sau Level 1, RX 0; tối đa một lần. Kiểm identity/không shared radio; một rollback creation nếu add thất bại. Chưa nghiệm thu phần cứng |
| Level 3 | **Không triển khai reset USB/module reload** | Không có tác động bus/module dùng chung; khi không phục hồi được, hướng dẫn reconnect USB rồi Refresh Adapters |

Manual có tối đa **ba RX checks tổng cộng**, không cộng thêm ba lượt lên automatic Assessment. Automatic tiếp tục ba RX checks (initial + hai soft recovery), không Level 2/3 và không cooldown mới. Khi RX tăng nhưng không thấy Beacon mục tiêu, manual dừng với target-not-observed, không dùng Level 2. Counter unavailable không được dùng để biện minh Level 2.

Success yêu cầu Beacon thực tế, không dựa vào UP/type Monitor/exit 0/counter tồn tại. Sau manual success USB đã trở về Managed; GUI chỉ nói RX đã verified **tại lần kiểm đó**, không hứa lần chuyển mode sau. Manual không nhận đường dẫn Assessment và không sửa/xóa hồ sơ; recovery failure không thay đổi hồ sơ vừa hoàn tất.

## Diagnostics và safety

Log riêng: `$XDG_STATE_HOME/secure-wave/recovery.jsonl`, mặc định ghi chép cục bộ, directory 0700/file 0600, không follow symlink file. Timestamp UTC/monotonic, kernel, USB/interface/path/PHY/driver, reason, level/attempt, RX delta, Beacon, duration, state và cleanup. Root helper gửi thêm NM/supplicant/profile state đã lọc. Không log secret/PSK, API key, raw worker request hoặc packet payload. Synthetic test logs đặt riêng trong ghi chép cục bộ.

Phân biệt `rx_silent`, `target_not_observed`, `rx_counter_unavailable`, AP unavailable/channel changed, capture-process error, adapter busy/changed và cancel. Cleanup success là trạng thái restore, không bị hiểu thành RX recovery success. Log thất bại không làm mất evidence đã có.

Không ngắt kết nối USB đang có active connection/routes; từ chối thay vì tự xóa profile hay kill capture lạ. Guard packet socket đã được sửa sau kiểm thử thật: không coi socket LLDP datagram của NM là raw/ETH_P_ALL capture. Khóa chung bảo vệ các thao tác của ứng dụng; không bảo đảm kiểm soát mọi chương trình đặc quyền ngoài ứng dụng.

## Software validation

Regression sau chỉnh sửa: **433 passed, 3 skipped** (baseline 410/3; thêm 23 ca), không vô hiệu hóa test. Các ca mới bao phủ internal/no USB, unplug/replacement/cancel, cạnh tranh khóa khác thread và nested release, Level 1 success/failure, protocol Level 2 bounded, RX positive/no target, counter unavailable, exhausted attempts, cleanup, guard NM-vs-capture, identity đổi trước Level 2, add failure và rollback cùng PHY. Đây là test synthetic, không thay nghiệm thu phần cứng.

Kiểm Tkinter thực tế với page mới: nút disabled khi không USB hoặc job bận; gọi action không USB bị từ chối an toàn. Chưa nghiệm thu nút end-to-end với quyền Polkit và đóng toàn ứng dụng trong recovery. Worker/close hiện tại vẫn chờ cancel/cleanup.

## Hardware validation

USB TP-Link `2357:010c`, rtl8xxxu, `USB thử nghiệm`; kernel `7.0.0-38-generic`. Scan xác nhận AP thử nghiệm / `BSSID đã ẩn`, channel 8 / 2447 MHz trước acquisition. Capture 60 giây, chỉ một chu kỳ, không cố chạy nhiều lần tìm lỗi.

| Bước | Kết quả |
| --- | --- |
| Recover Adapter đầu | **PASS Level 1**: readiness đầu RX 0; soft restart, check thứ hai RX +60, 1 target Beacon; cleanup confirmed |
| Passive | **PASS**, sáu file, 247 target frames |
| Connected | **PASS**, verified, sáu file, 205 Passive Evidence frames; frame count không được dùng thay verification |
| Passive ngay sau Connected | **PASS**, sáu file, 243 target frames; không cooldown |
| Manual Recover sau failure bước cuối | Không cần: bước cuối thành công, không ép lỗi |
| Cancel Recovery | **PASS**: cancel khi helper đã vào Monitor, trước capture; trở về NM 30/managed yes/disconnected, no link |

Tỷ lệ manual RX recovery đo được: **1/1 phiên**, thành công ở Level 1, tổng hai readiness checks (first-check success 0/1). Có RX failure thật trước soft restart. Mẫu một phiên không chứng minh tỷ lệ ổn định chung; không nâng số liệu cũ 15/16 thành kết quả mới. Một C/P/P cycle đều thành công, không lặp thêm. Level 2/3 hardware success rate: **chưa có dữ liệu**, không lấy mock thay số liệu thật.

Lần cấp quyền Polkit đầu không được xác nhận và đã hủy, chưa chạy RX; lưu riêng `polkit-unconfirmed.json`. Một lần preflight bị guard LLDP quá chặt từ chối trước mutation, đã sửa, lưu riêng `busy-guard-before-fix.json`. Không giấu hai lượt này nhưng không tính chúng là USB RX recovery failure/success.

Các phép RF sau đó dùng **cùng root-owned helper**, harness thay launcher Polkit bằng `sudo -n` đã có sẵn, không mật khẩu argv/file/log. Production vẫn dùng Polkit, một helper/session; không cài policy passwordless. Vì vậy **không coi trải nghiệm cấp quyền GUI là đã nghiệm thu**. Credential Connected được nhập qua zenity desktop và anonymous pipe, không trong chat/log/file.

## Integrity và trạng thái cuối

Baseline đầu nhiệm vụ **725 file** gồm 537 file nền và Assessment/failed artifacts từ cooldown đã tồn tại; **725/725 nguyên SHA-256** sau test. Danh sách private ở ghi chép cục bộ và `integrity-after.json`. Ba Assessment mới kiểm full schema, AI Input/context, inventory sáu file và PCAP SHA-256 khớp evidence. Không reprocess/sửa hồ sơ cũ.

Installed helper `/usr/local/lib/secure-wave/linux_monitor_helper.py` root-owned khớp repository SHA-256 `6e7306ceefab75d24fae2dce5e93b98b7354a6a0201a52ec605520c3bf38416f`; backup bản cũ ở ghi chép cục bộ. Không đổi kernel/driver/firmware, EEPROM/eFuse hoặc reset bus/module.

USB cuối phiên Managed, NM-managed yes/state 30 disconnected, supplicant disconnected; không temporary Assessment profile/helper/capture/probe. Main IPv4/IPv6 routes và DNS khớp trong hardware cycle; không cấu hình `wlp2s0`. Khóa USB đã nhả. GUI cũ vẫn mở; mã mới có hiệu lực ở lần ứng dụng nạp source mới, không phải một phương thức phục hồi cần restart.

## Giới hạn / nghiệm thu

- Feature đã triển khai và Level 1 được chứng minh phục hồi RX 0 trong một phiên thật; **chưa đủ nghiệm thu phát hành mọi cấp/GUI**. Level 2 mới có test phần mềm, không bảo đảm có ích với rtl8xxxu này.
- Level 2 có thể không tạo lại được VIF hoặc udev đổi name; fail rõ và hướng dẫn reconnect, không reset/reload tùy tiện.
- Recovery yêu cầu USB còn hiện diện và khởi đầu Managed/disconnected. Orphan Monitor state, active USB connection, lingering profile, external capture hoặc mất thiết bị sẽ bị từ chối, cần xử lý trạng thái/reconnect thay vì mutation không rõ phạm vi.
- RX positive/no target có thể do AP/RF; không hứa recovery sẽ giải quyết. AP unavailable/channel changed cần scan/select lại. Không điều tra lại root cause.
- Chưa thử hardware no-AP, Level 2, GUI close, Polkit end-to-end. Cancel đã kiểm bằng cùng cancellation event/helper, chưa phải thao tác nhấn nút GUI end-to-end.
- **Collector tổng thể NOT-READY**, không thay đổi kết luận ổn định lâu dài từ một chu kỳ tốt. Monitor-first, Batch và cooldown tiếp tục hoãn.

Raw hardware/cancel, log và snapshot nguồn giữ ở ghi chép cục bộ; checkpoint tiếp tục tại `docs/USB_COOLDOWN_PROGRESS.md`. Không có commit/push/merge.
