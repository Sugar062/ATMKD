# Linux Collector Guide

## Luồng sử dụng

1. Dùng card tích hợp để duy trì Internet. Cắm USB Wi-Fi đã ngắt kết nối rồi chạy `bash scripts/run_ubuntu.sh`.
2. Wi-Fi Scanner tự quét khi có đúng một card USB. Nếu có nhiều USB, chọn đúng card rồi nhấn **Scan Networks**. Dùng **Refresh Adapters** sau khi cắm lại USB.
3. Chọn BSSID được phép, nhấn **Start Assessment**, kiểm tra USB, tần số và xác nhận quyền đánh giá. Xác thực Polkit nếu được hỏi. Chọn **Capture duration (s)** từ 1 đến 300 giây, mặc định 60 giây.
4. Sau khi khôi phục adapter, ứng dụng tự đọc PCAPNG bằng TShark, tạo bằng chứng, truy xuất Knowledge và kiểm tra schema. **Assessment Results** hiển thị số frame mục tiêu, chất lượng, đặc trưng và dữ liệu chưa xác định.
5. **Open Assessment Folder** mở thư mục riêng `~/Documents/Secure-Wave-Analyzer/Assessments/<SSID>__<local-time>__<short-id>/` theo mặc định. Nếu hệ thống có cấu hình thư mục Documents riêng, ứng dụng dùng vị trí đó. Thư mục chứa `capture.pcapng`, `full_evidence.json`, `compact_evidence.json`, `retrieved_knowledge.json`, `ai_input.json` và `manifest.json`. Chỉ chia sẻ bản ẩn danh từ **Export Assessment**.
6. **Copy AI Input** sao chép đầu vào đã lưu từ trang kết quả. Khi chưa có model, kiểm tra ba trạng thái **Evidence Collection Completed**, **AI Input Ready**, **AI Model Not Configured**. Chỉ có `ai_output.json` sau khi inference thành công và đầu ra đạt kiểm tra schema, ID và tham chiếu.

Phiên đang chạy lưu riêng trong `.assessment-staging` bên dưới vị trí Assessment. Sau khi đối chiếu đủ sáu file, nội dung và SHA-256 của capture, ứng dụng công bố cả thư mục bằng một lần đổi tên. Khi hủy hoặc gặp lỗi, xem thư mục của lần chạy trong `Failed_Assessments` và đọc `failure.json` để biết bước, lý do và thời điểm. Assessment History chỉ đọc các thư mục đã công bố. **Import & Capture** vẫn hỗ trợ nhập file và thu thủ công.

**Settings → Assessment Storage Location** đổi vị trí ghi cho các phiên mới. Assessment History đọc thư mục cũ `~/.local/share/secure-wave/assessments/`, mặc định mới và các thư mục từng chọn. Ứng dụng không di chuyển hồ sơ cũ. Tên thư mục có thể chứa SSID nên chỉ chia sẻ bản export ẩn danh. Replay từ History dùng AI Input đã lưu và ghi kết quả riêng trong cấu hình ứng dụng; hồ sơ chưa có context phiên bản vẫn xem và export được. Report SQLite và scan cũ có tab riêng trong Assessment History.

## Scanner

`collector/linux.py` dùng `iw dev`, `iw phy ... info` và sysfs để khám phá card. Danh sách frequency loại channel disabled; regulatory restrictions giữ nguyên trong Adapter Details. USB được nhận qua sysfs ancestors có idVendor/idProduct, không hardcode interface hay driver. Không yêu cầu lsusb để parser hoạt động; lsusb chỉ dùng chẩn đoán/setup.

Scan dùng `nmcli --terse --escape yes --fields SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS device wifi list ifname IFACE --rescan yes`. Mỗi BSSID là một AP; SSID rỗng là hidden. Unicode, dấu hai chấm và backslash được xử lý trong parser. Cột Authentication/Flags giữ cả WPA và RSN flags, không suy diễn bộ cipher hoàn chỉnh từ nhãn WPA2/WPA3. Encryption chưa xác định được ghi Unknown. Signal của nmcli là %, không được đổi giả thành dBm. Last Seen là thời điểm ứng dụng đọc scan, không phải timestamp của Beacon. NetworkManager có thể trả cache dù đã yêu cầu rescan; freshness ghi rõ rescan requested. Scan có thể phát probe; phần Live Capture là thụ động.

Kết quả scan không được đưa thẳng thành kết luận LOW/MEDIUM/HIGH. Capture frame là nguồn bằng chứng khác. Một card 2.4 GHz không được dùng capture AP 5/6 GHz. Không có channel hopping trong live; nếu AP đổi channel, refresh scan và capture lại.

## Capture và adapter lifecycle

Trên máy cài mới, cài helper theo `scripts/setup_ubuntu.sh`. Level 2 dùng nguyên giao thức phiên của helper hiện có.

```bash
sudo install -o root -g root -m 0644 scripts/linux_monitor_helper.py /usr/local/lib/secure-wave/linux_monitor_helper.py
```

`collector/live.py` kiểm tra lại identity/capability/frequency và gọi helper root-owned qua pkexec. `scripts/linux_monitor_helper.py` kiểm tra trust boundary lần nữa, khóa một monitor lease trên máy và snapshot trạng thái. Không đổi card tích hợp, không kill NetworkManager, không chạy injection/deauth/password cracking.

dumpcap chạy bằng tài khoản thường với quyền capture đã được hệ thống cấp. Lệnh dùng radiotap link type `IEEE802_11_RADIO` và bộ lọc Beacon riêng cho bước kiểm tra sẵn sàng.

```text
type mgt subtype beacon and wlan addr3 SELECTED_BSSID
```

Lượt thu chính giới hạn khung quản lý theo BSSID và đầu gửi hoặc đầu nhận. Dumpcap chuyển packet vào pipe để bộ giảm dữ liệu ghi PCAPNG. Tệp giữ Beacon, Probe Response và metadata cố định của Authentication, (Re)association, Disconnect và SA Query nhìn thấy được. Bộ giảm dữ liệu loại phần thân xác thực, định danh client, PMKID, frame Protected, data, EAPOL và control traffic. PCAPNG là bản chiếu metadata đã giảm dữ liệu. File PCAPNG có mode 0600 trên Linux; thư mục do người dùng chọn cần riêng tư. Giới hạn: 300 giây, 16 MiB, 20000 frame, snaplen 4096 byte; driver/libpcap phải hỗ trợ filter và radiotap, nếu không báo lỗi thay vì fallback sang Ethernet hoặc capture không lọc. Progress hiển thị elapsed, thời lượng và bytes; frame count chỉ xác nhận sau TShark parse.

Trước khi bật monitor, ứng dụng yêu cầu NetworkManager quét lại trên USB và đối chiếu BSSID cùng tần số đã chọn. Sau khi helper xác nhận monitor và tần số, dumpcap có tối đa 5 giây để nhận Beacon mục tiêu đầu tiên vượt qua kiểm tra dữ liệu. Bước kiểm tra chỉ dùng bộ nhớ. Nếu chưa nhận Beacon, helper trả USB về managed để ứng dụng quét lại đúng AP rồi mới mở monitor ở tần số đã xác nhận. Có tối đa hai lần phục hồi trong cùng phiên Polkit. Một lần xác thực bao gồm khởi tạo, các lần thử lại và khôi phục. Bộ đếm RX chỉ dùng chẩn đoán. Log ghi exit code, số frame khớp bộ lọc, số được giữ và số quảng bá hợp lệ. GUI phân biệt lỗi dumpcap, lỗi giảm định danh và thiếu Beacon.

Stop gửi SIGINT dumpcap để kết thúc file, rồi xử lý phần đã thu. Cancel không công bố evidence. Cả hai đóng stdin lease để helper restore. Helper có deadline độc lập duration + 30 giây sau READY, và cleanup trong finally. Đóng GUI yêu cầu cancel và chờ worker; hard crash GUI gây EOF cho helper. Không bảo đảm recovery khi helper bị SIGKILL, mất điện hoặc USB đã bị rút. Lỗi khôi phục được hiển thị, không báo thành công.

## Pipeline và schema

Hai mode cùng đi qua `WifiEvidenceService.inspect_capture` → PcapReader → Assessment → `build_evidence` → Compact Evidence → deterministic Knowledge Retrieval. Không có parser live thứ hai. PcapReader kiểm tra signature, giới hạn kích thước output và actual frame encapsulation. Chấp nhận WTAP raw IEEE 802.11, Prism, radio, radiotap, AVS, NetMon; capture Ethernet hoặc rỗng bị từ chối. Mixed non-WLAN link-layer cũng bị từ chối để không đánh giá nhầm capture. Parser không lấy payload khỏi TShark.

Full và Compact giữ phiên bản bao `1.0.0`. AI Output giữ `1.1.0`. Level 2 thêm context `1.2.0` và `capture_profile = advanced_passive`. Live dùng `assessment_mode = import_capture` để chỉ bước đọc PCAPNG, đồng thời ghi nguồn thực tế `live_capture` trong collection, context và manifest. Trường mới và cách đọc hồ sơ cũ được mô tả trong [AI Integration Guide](AI_INTEGRATION_GUIDE.md).

`extensions.evidence_quality` và manifest chứa chất lượng dữ liệu:

| Status | Ý nghĩa |
|---|---|
| NO_EVIDENCE | Không có quảng bá mục tiêu hợp lệ; không build input AI giả |
| PARTIAL_EVIDENCE | Thiếu trường cần thiết, frame lỗi/truncated, mismatch channel hoặc có xung đột |
| EVIDENCE_READY | Có quảng bá và bộ trường cần cho protocol quan sát; vẫn có giới hạn thụ động |

Một Beacon đầy đủ có thể ready; 1000 Beacon thiếu AKM vẫn partial. Có conflict không có nghĩa AP chắc chắn nguy hiểm. Không bắt buộc có WPS/SAE extension để ready vì vắng mặt không chứng minh disabled. Các trường không thể biết từ capture vẫn nằm trong missing_information ngay cả khi ready.

## AI preview và bundle

Knowledge được retrieve bằng Python, không gọi model; tab preview chứa IDs/content/source URLs. Evidence Review có byte size của Full, Compact và Knowledge, cùng phương pháp ước lượng token thô hiện có. Tắt Retrieve Knowledge rồi Build Evidence để cập nhật preview; export tuân theo checkbox hiện tại.

Bundle gồm `full_evidence.json`, `compact_evidence.json`, `retrieved_knowledge.json`, `manifest.json`. Mặc định GUI luôn ẩn danh; service có tùy chọn `anonymized=False` cho sử dụng cục bộ có chủ đích. Full sharing projection thay SSID/BSSID (kể cả live context), bỏ hash capture và đổi observation time sang tương đối. Compact không chứa SSID/BSSID/raw frames. Manifest giữ assessment ID/schema/time/source/limitations/quality/file list. Không có raw capture, adapter MAC/path, key, mật khẩu, payload hoặc định danh client. Radio/security fingerprints và thời điểm tạo assessment vẫn có thể liên kết; không phải bảo đảm không thể tái nhận diện.

Hàm `application.wifi_evidence.workflow.analyze_saved(folder)` đọc lại thư mục riêng để chạy provider đã cấu hình mà không cần capture lại. Nội dung `ai_input.json` khớp với hai đối số của interface.

```python
payload = json.loads((folder / "ai_input.json").read_text(encoding="utf-8"))
result = analyzer.analyze(**payload)  # evidence, knowledge
```

Khi tích hợp provider, lưu prompt thực tế tại nơi tạo yêu cầu gửi model, chỉ lưu nội dung prompt trong thư mục riêng. Không sao chép headers, API key hay thông tin xác thực. Interface hiện tại không cung cấp prompt. Chưa cấu hình provider thì bỏ qua inference. Bundle cho phép thành viên AI thử model trên máy không có card hoặc capture gốc. Không merge `feature/qwen-provider` trong branch này.

Nguồn: [dumpcap manual](https://www.wireshark.org/docs/man-pages/dumpcap.html), [Wireshark encapsulation IDs](https://www.wireshark.org/docs/wsar_html/wtap_8h_source.html), [iw command reference](https://man.cgr.dev/help/usr/bin/iw), [Wireshark privilege separation](https://wiki.wireshark.org/CaptureSetup/CapturePrivileges).
