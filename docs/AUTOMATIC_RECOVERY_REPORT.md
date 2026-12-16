# Automatic Adapter Recovery và Assessment Output

**Đã triển khai; kiểm chứng ban đầu qua GUI/Polkit trên USB thật. Collector tổng thể vẫn NOT-READY.** Một chu kỳ tốt không chứng minh ổn định lâu dài. Không nghiên cứu driver, chạy lại cooldown, bật Monitor-first/Batch hoặc commit/push/merge.

## Thay đổi

- `collector/recovery.py`: adapter health độc lập AP, nhớ/reload lỗi RX gần nhất từ diagnostics, tích hợp Managed Scan; phân biệt reception với target availability. Level 2 giữ explicit opt-in, không tự bật vì chưa nghiệm thu phần cứng.
- `collector/live.py`: dùng lại Collector/helper/session hiện có. Generic probe chỉ xuất metadata BSSID/frequency của Beacon, không ghi PCAP chẩn đoán; giới hạn thời gian/số frame. Phân loại capture-process error. Recovery thành công tiếp tục main capture trên cùng helper/Monitor/lock; thêm mốc diagnostics. RX tăng nhưng thiếu target không gây restart radio.
- `collector/usb_session.py`: phân biệt target-not-observed với generic Beacon-not-observed; không coi counter unavailable/reset là RX 0.
- `application/wifi_evidence/workflow.py`: Complete mặc định, Partial cần quyết định; retry collection tối đa một lần; quality gate trước publish, giữ các inventory/equality/hash checks hiện có.
- `gui/pages/scanner.py`, `gui/workers.py`: bỏ nút Recover Adapter chính, giữ Adapter Status/progress, điều phối scan/recovery và hộp thoại quyết định qua queue trên Tk thread. Cancel/close và lỗi dialog không làm worker mắc kẹt. Scan vẫn lưu qua repository hiện có.
- Tests mới `tests/test_automatic_recovery.py`, isolation fixture `tests/conftest.py`; cập nhật các ca trong `test_adapter_recovery.py`, `test_linux_collector.py`, `test_assessment_workflow.py`, `test_connected_assessment.py`, `test_connected_partial.py` cho policy mới. Không xóa/vô hiệu hóa test. Fixture GUI có radiotap frequency provenance, thay vì nới gate cho capture thiếu frequency.

Không sửa privileged helper trong nhiệm vụ này: tái sử dụng bản root-owned đã triển khai, SHA-256 `6e7306ceefab75d24fae2dce5e93b98b7354a6a0201a52ec605520c3bf38416f`. Không sửa Evidence/AI contracts, KB, RAG, AI provider/output validator, schema, History cũ hoặc Import/Export contract.

## Flow thực tế

**Scan:** acquire khóa chung → discover USB hiện tại → fast path một Managed Scan nếu không có lỗi RX đã biết. Nếu degraded: health/recovery qua Collector hiện có, không dùng AP đang chọn → kiểm Beacon metadata trên một frequency PHY cho phép → restore Managed → Managed Scan. Health thất bại nhưng Managed Scan còn dùng được thì trả danh sách kèm warning; không gọi Managed Scan là bằng chứng Monitor RX chắc chắn hoạt động. Scan không cần AP được chọn trước đó.

**Assessment:** target verification riêng dưới USB lock → helper Monitor → actual RX + target Beacon → tối đa hai soft restarts nếu RX silent/không xác minh được → readiness thành công → **giữ Monitor/helper/lock và capture ngay**. Không restore Managed hoặc scan giữa readiness thành công và main capture. Chỉ restore sau main capture; giữ workflow lock qua processing/validation/publish và Connected cleanup. Mỗi recovery cần rescan/reinitialize đều kiểm lại identity/frequency theo lifecycle cũ. Không tạo engine/mode controller thứ hai.

Recovery adapter không kiểm SSID/BSSID/availability của AP cũ. AP hint chỉ có thể gợi ý frequency hợp lệ; generic verification không gọi target verifier. AP biến mất hoặc đổi kênh là lỗi target, không tự đồng nghĩa lỗi USB. Có RX nhưng không có target Beacon thì dừng target collection, không restart adapter. Generic có RX nhưng chưa xác minh Beacon là inconclusive, không nâng recovery mạnh. Scan health vẫn yêu cầu USB hiện diện, idle và Managed theo helper hiện có; active connection/profile/capture lạ không bị tự ý xóa/kill.

Level 1 dùng tự động trong giới hạn initial + hai restarts, không tăng lên 10/20. Level 2 VIF recreation vẫn còn trong engine/helper dưới explicit diagnostic opt-in, **không mở tự động trong Scan/Assessment** vì chưa có hardware acceptance. Không Level 3, USB reset, driver reload, firmware/kernel modification hoặc cooldown cố định.

## Complete / Partial và quality gate

Connected thiếu Passive sau bounded recovery phải hỏi **Retry Collection / Continue with Connected-only Evidence / Cancel Assessment**. Default/headless không có consent: Failed, không kết nối và không tự lưu Partial. GUI có consent thì mới tiếp tục kết nối trong phạm vi đã được người dùng cho phép. Retry chỉ chạy lại collection một lần, chưa tiêu thụ credential hay lặp Connected. Staging giữ trong lúc chờ quyết định; attempts thất bại/cancel được lưu riêng và secret được clear khi kết thúc.

Connected phải `completed/verified`, BSSID đúng target; unverified không được publish Complete. Nếu user chấp nhận Connected-only và connection verified: đúng **5 JSON**, scope `connected_only` theo contract cũ, không PCAP giả. Complete: **6 file** gồm capture thật. Không dùng capture cũ/AP khác, không chuyển Partial thành Complete. Evidence đã có không bị xóa khi recovery hoặc verification sau đó thất bại; hồ sơ publish cũ không bị chỉnh sửa.

Gate tái sử dụng full schema/AI Input/context/egress validation; đọc lại actual PCAP bằng reader hiện có; đối chiếu target BSSID, channel/frequency, collection provenance, capture metadata/hash, frame statistics và capture evidence references. Local connected BSSID và projection verification phải nhất quán. Giá trị `full.assessment_mode=import_capture` cho bundle PCAP giữ nguyên contract hiện tại; không tự đổi enum thành Connected. Manifest mode/profile lấy từ connected projection như trước. Saved JSON parse/equality, inventory, ID và SHA-256 checks chạy trước move ra final root. Validation failure không publish Complete. Import/Export và hồ sơ cũ không bị áp policy mới hồi tố.

Hộp thoại quyết định chạy trên Tk thread; worker giữ khóa và chờ response bằng Event, có thể Cancel/close. Không gọi Tk từ worker, không chặn event loop bằng sleep. Checkbox authorization/credential vẫn ở Start Assessment; không tự nhập hoặc đọc password.

## Kiểm thử phần mềm

**449 passed, 3 skipped**; baseline 433/3, thêm 16 ca. Log cuối: ghi chép cục bộ. Bao phủ AP cũ biến mất, generic metadata allowlist, Scan không AP/degraded/fast path/warning fallback, default Complete/explicit Partial/retry limit, unverified rejection, target/frequency/provenance/hash tampering, same helper/Monitor capture, lock/concurrency, cancel/decision exception và cleanup. Những ca legacy auto-Partial đổi sang explicit opt-in hoặc expected failure; không bỏ test để đạt PASS. Health/log của test được cô lập, không làm nhiễu diagnostics thật.

## GUI → Polkit → USB thật

Môi trường bị gián đoạn giữa nhiệm vụ: trước đó thấy kernel -38; sau resume máy chạy **7.0.0-44-generic**, USB tạm vắng. Không phải do tool đổi kernel. Người dùng kết nối lại USB **trước** chu kỳ; không reset/replug/reload giữa các Assessment. Tất cả RF validation dưới đây diễn ra trên -44, không phải kernel A/B experiment.

Khởi động đúng `bash scripts/run_ubuntu.sh`, GUI UID 1000. Điều khiển các nút/target selection bằng Tcl/Tk callbacks của cửa sổ thật, không monkeypatch backend. User nhập Wi-Fi credential và bấm Start trực tiếp trong dialog Connected. Root helper đi qua `pkexec`/Polkit thật, không launcher `sudo -n` thay thế như phiên trước. Quan sát helper root là child của GUI; authorization có hiệu lực. Không đọc/ghi trường password hoặc cài policy passwordless. Không khẳng định lần nào cũng cần nhập lại Ubuntu password vì agent/session có thể giữ authorization.

USB `2357:010c`, rtl8xxxu, `USB thử nghiệm`. GUI Scan xác minh AP thử nghiệm / `BSSID đã ẩn`, channel **8 / 2447 MHz** trước acquisition. Chỉ chạy **một chu kỳ** và một thao tác Cancel bổ sung, không ép Level 2 hoặc chạy nhiều Assessment tìm lỗi.

| GUI bước | Kết quả |
| --- | --- |
| Refresh/Scan khi chưa chọn AP | PASS: có danh sách, warning Managed scan không bảo đảm Monitor RX |
| Passive đầu | RX readiness **0,0,62**; check 3 có 1 target Beacon sau hai soft restarts; capture **288 frame, 6 file** |
| Scan → Connected | Readiness **0,12**, sau một soft restart; **277 frame, completed/verified, 6 file** |
| Scan → Passive ngay sau Connected | Readiness **13**, **258 frame, 6 file** |
| Cancel Operation từ GUI | Hủy capture ở khoảng 18/60s, Start đang disabled; attempt `cancelled`, không manifest Complete, cleanup đúng |

Có RX failure thật trong phiên này, không dùng mock thay thế. **2/2 collection gặp initial RX 0 đã được automatic soft recovery cứu**, trong mẫu ba Assessment completed; không suy rộng thành tỷ lệ ổn định chung. Diagnostics ghi `main_capture_start/same_monitor_session=true` ngay sau check thành công, không có restore/scan chen giữa; helper PID quan sát 6912 giữ nguyên trước/sau readiness Passive đầu. Các session completed đều cleanup success. Cancel giữ attempt riêng và giữ ba output thành công nguyên vẹn.

Ba bundle mới được đọc lại bằng quality gate phiên bản cuối: JSON/schema/AI Input/context, actual PCAP/target/metadata/provenance/references/hash, inventory sáu file đều hợp lệ. Connected local BSSID/projection/manifest verified nhất quán. Không có automatic Partial trong hardware cycle này; GUI Partial choice/retry/error cases mới software-validated, chưa tái hiện thiếu Passive đến hết budget trong chu kỳ này.

Scan degraded/generic Beacon health và Level 2 không được kích hoạt trên phần cứng lần này: recovery đã thành công trong Assessment trước khi trở thành failed/degraded. Không dựng trạng thái lỗi giả để gọi đó là nghiệm thu thật. Software tests kiểm các nhánh này. Không kết luận Recover Adapter “chỉ chạy được một lần”.

## Integrity, trạng thái cuối và giới hạn

Baseline thực tế **724/724 file Assessment cũ giữ nguyên SHA-256**, gồm dữ liệu người dùng mới trước nhiệm vụ; không cố dùng lại số 725. Danh sách ghi chép cục bộ, `after.json`. Các thay đổi chưa commit đầu nhiệm vụ ngoài file chủ đích sửa giữ nguyên theo snapshot `source-before.json`/`initial.patch`. Không commit/push/merge/stash/reset.

Main IPv4/IPv6 routes và DNS khớp digest trước/sau hardware cycle, không cấu hình `wlp2s0`. USB cuối: Managed, NM-managed yes/state 30, supplicant disconnected, no temporary profile; lock có thể acquire/release, không capture/helper còn chạy. GUI được nạp lại sau khi idle để nhận mã cuối; đây là cập nhật phiên bản đang chạy, không phải thao tác recovery bắt buộc. Người dùng bình thường chỉ cần Scan → chọn Wi-Fi → Start Assessment.

**Đã triển khai:** automatic Scan health, AP-independent recovery, same-session Assessment recovery, default Complete/explicit Partial và output gate. **Software-validated:** các nhánh lỗi/policy/generic/degraded/Level 2 hiện có. **Hardware-validated:** GUI/Polkit, target Scan, automatic Level 1 recovery từ RX 0, một Passive→Connected→Passive cycle, Cancel/cleanup và ba complete bundles.

**Còn giới hạn:** một cycle không phải acceptance ổn định dài hạn; chưa hardware-validated Level 2, generic/degraded Scan branch và Partial modal sau exhausted RX; không bảo đảm orphan Monitor/USB mất/active USB connection có thể phục hồi tự động. Không tuyên bố sửa driver hoặc mọi lần Monitor tiếp theo sẽ nhận frame. Collector vẫn **NOT-READY**.

Raw evidence review: ghi chép cục bộ; recovery log riêng tại ghi chép cục bộ, không credential/payload. Checkpoint: `docs/USB_COOLDOWN_PROGRESS.md`.
