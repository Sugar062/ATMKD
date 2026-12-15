# Ubuntu hardware acceptance test

Trạng thái ban đầu của tài liệu: **BLOCKED — chưa chạy trên Ubuntu máy thật**. Không chuyển các mục thành PASS chỉ vì automated/mock tests pass. Người kiểm thử ghi ngày, Ubuntu/kernel, Python/TShark/driver version, VID:PID, AP lab và commit hash vào bản ghi riêng tư; không đưa SSID/BSSID thật/capture lên GitHub.

## Chuẩn bị

- Ubuntu 24.04 LTS desktop máy thật; USB TP-Link TL-WN722N V2 (`2357:010c`, RTL8188EUS), driver đã hoạt động monitor trước đây.
- Card tích hợp giữ Internet. USB không kết nối mạng, tắt auto-connect của profile USB trong Ubuntu Network Settings. Không dừng NetworkManager toàn hệ thống.
- AP lab 2.4 GHz do bạn sở hữu/được phép đánh giá; biết channel và cấu hình RSN/PMF/WPS để đối chiếu. Nên dùng channel cố định cho lần đầu.
- Thư mục riêng tư ngoài repository, ví dụ `mkdir -m 700 -p "$HOME/secure-wave-lab"`.
- Không cài Ollama/model, không deauth/inject/crack. Không chạy GUI root.

## Nghiệm thu luồng tự động

Với một USB đã ngắt kết nối, kiểm tra ứng dụng tự quét. Chọn BSSID lab và nhấn Start Assessment. Sau xác nhận, chờ trang kết quả tự mở. Đối chiếu số Beacon với capture, kiểm tra USB về managed và Internet trên card tích hợp. Khi chưa cấu hình AI, kiểm tra đủ sáu file theo [hướng dẫn](LINUX_COLLECTOR_GUIDE.md), không có ai_output.json. Trong thư mục kết quả, chạy lệnh sau để so sánh dữ liệu.

```bash
python3 - <<'CHECK'
import json, pathlib
def read(file):
    return json.loads(pathlib.Path(file).read_text(encoding="utf-8"))
assert read("ai_input.json") == dict(evidence=read("compact_evidence.json"), knowledge=read("retrieved_knowledge.json"))
CHECK
```

Kiểm tra bundle ẩn danh và thử hủy ở lần chạy thứ hai. Không công bố bằng chứng mới khi hủy.

## Các bài kiểm thử theo thứ tự

Mỗi mục ghi một kết quả riêng: PASS / FAIL / BLOCKED / NOT TESTED. Khi FAIL, giữ thông báo lỗi, kiểm tra adapter state, dùng Import Capture để tiếp tục demo nếu cần.

| # / Mục tiêu | Điều kiện ban đầu | Thao tác | Kết quả mong đợi | Tiêu chí PASS | Nếu FAIL |
|---|---|---|---|---|---|
| 1. Clone đúng repository | Git và Internet | `git clone --branch feature/linux-collector https://github.com/Sugar062/ATMKD.git`; `cd ATMKD` | Repository Sugar062/ATMKD có code Linux | `git remote -v` đúng URL; không có capture/venv/model trong tracked files | Kiểm tra mạng/quyền GitHub/URL; không clone nhánh AI thay thế |
| 2. Xác nhận branch | Bài 1 xong | `git branch --show-current`; `git rev-parse HEAD`; `git status --short` | feature/linux-collector và tree sạch | Branch đúng, lưu hash để đối chiếu handoff | `git fetch origin`; checkout đúng branch; giữ lại thay đổi cá nhân trước khi chuyển |
| 3. Setup dependency | Desktop user có quyền sudo | `bash scripts/setup_ubuntu.sh`; nếu cần theo UBUNTU_SETUP cấp nhóm wireshark rồi logout/login; `bash scripts/setup_ubuntu.sh --check` | apt/pip/venv/helper và non-root dumpcap sẵn sàng | --check exit 0; Python >=3.11, Tk import được | Đọc lỗi apt/pip/phiên bản; xử lý quyền dumpcap theo setup; không chạy GUI sudo |
| 4. Nhận USB hệ thống | Setup xong; USB chưa cắm | Cắm TP-Link; khi cần `lsusb`, `iw dev`, `iw phy` | USB 2357:010c và một interface wireless hiện ra | Nhận đúng hardware và driver; không dựa vào tên wlan1 | Đổi cổng USB, kiểm tra driver/kernel log; không cài driver lạ; chuyển Import fallback |
| 5. Khởi động GUI | Desktop session bình thường | `bash scripts/run_ubuntu.sh` | Wi-Fi Scanner hiện, không có lỗi DLL Windows hoặc thiếu model | GUI phản hồi, OS Linux, AI Model Not Configured | Lưu stack trace/log cục bộ; kiểm tra Python/Tk/venv/DISPLAY |
| 6. Adapter detection | USB và internal đều hiện trong iw | Wi-Fi Scanner → Refresh Adapters → chọn USB → Adapter Details | Interface/MAC/vendor/driver/bus/mode/state/bands/channels/monitor capability | USB đúng VID:PID; internal không tự được chọn; 2.4 GHz và monitor capability đúng kết quả iw | So sánh iw/sysfs; thiếu monitor thì BLOCKED hardware, không ép mode hoặc cài driver tự động |
| 7. Scan Networks | USB managed, NetworkManager đang chạy | Chọn USB → Scan Networks; thử search Unicode, sort Channel/Signal, scan lại | Danh sách BSSID thật, có nguồn nmcli, thời gian đọc, band/frequency/signal/security flags | AP lab hiện; trùng SSID khác BSSID là các dòng riêng; GUI không treo | Kiểm tra nmcli radio/policy, USB range/band; Refresh Adapters; không điền AP giả |
| 8. Target selection | AP lab trong scan | Chọn đúng BSSID → Network Details → Advanced Capture | Trang Capture Evidence ghi đúng adapter/AP/channel | Target khớp AP lab và USB đã xác nhận; chưa đổi mode trước Start | Scan lại nếu AP/channel stale; không nhầm AP khác cùng SSID |
| 9. Trạng thái/quyền | USB disconnected, không có route; internal có Internet | Chọn 30s → Start → xác nhận quyền/AP/USB → chọn thư mục riêng tư → xác thực Polkit | PREPARING rồi CAPTURING, monitor mode/frequency được xác minh | Chỉ USB đổi mode; internal vẫn online; không cần mở Wireshark | Thiếu quyền: hủy prompt hoặc cấu hình dumpcap; USB connected/routed: disconnect/tắt auto-connect USB, không ngắt internal |
| 10. Thu thập live | Bài 9 đang CAPTURING | Quan sát elapsed/bytes; chờ 30s hoặc Stop and Process | File PCAPNG cục bộ, tiến độ, quá trình tự kết thúc/restore | GUI phản hồi; thời gian giới hạn; không chỉ lấy file tồn tại làm PASS | File rỗng/sai channel: refresh scan, kiểm tra USB/driver/AP, thử lại; không báo thành công giả |
| 11. Xác minh frame thật | Có file live | `tshark -n -r /private/path/capture.pcapng -T fields -e frame.encap_type -e wlan.bssid -e wlan.fc.type_subtype`; có thể xem bằng Wireshark nhưng không bắt buộc | Radiotap WTAP 23, BSSID mục tiêu, Beacon subtype 8 | Có >=1 Beacon hợp lệ, không Ethernet/data/auth/EAPOL/client frames; PCAPNG đọc được | Sai link-layer/filter hoặc không target: FAIL live; giữ lỗi cục bộ, không upload file |
| 12. Đối chiếu đặc trưng | Target evidence build được; biết cấu hình lab | Evidence Review/Full: xem privacy, RSN/WPA, cipher/AKM, PMF, WPS, RSSI/channel/Beacon interval | Trường quan sát có values/references, thiếu là unknown | Đúng IE thật khi đối chiếu TShark; không suy ra password/firmware/client negotiation | Kiểm tra version/unsupported_fields, frame lỗi/truncated/variants; không sửa JSON để ép khớp |
| 13. Full Evidence | Bài 12 xong | Mở Full Evidence; kiểm tra references/counts/limitations/extensions | Full 1.0.0, nguồn live_capture ở extensions, quality đúng mức | Evidence IDs/frame ranges truy ngược được; không có payload/client ID; target đúng | Kiểm tra data source/target scope; lưu lỗi schema và dùng import regression |
| 14. Compact JSON | Full hợp lệ | Mở Compact AI JSON và size summary | Security variants/counts/unknown/conflicts/references/limitations giữ lại | Không có SSID/BSSID/hash/payload; không có kết luận LOW/MEDIUM/HIGH do Collector | So sánh với Full theo evidence_id; báo mất thông tin, không rút gọn thủ công |
| 15. Retrieved Knowledge | Evidence đã build, chưa cấu hình AI | Xem IDs/content/source URL/byte size; bỏ Retrieve Knowledge rồi Build lại; bật và Build lại | Retrieval Python có thể tắt, không model | Khi tắt tab là []; khi bật có ID/nguồn phù hợp; Run AI báo AI_NOT_CONFIGURED | Kiểm tra knowledge_base files; không tạo kết quả AI giả hay tải model để chữa retrieval |
| 16. Export bundle | Evidence đã build; thư mục riêng tư | Export Assessment Bundle (anonymized) | 4 file JSON trong assessment folder | Full/Compact/Knowledge/Manifest có cùng assessment ID; SSID/BSSID thật/hash không trong bundle; không có raw capture/key/client ID | Không chia sẻ bundle lỗi; báo lại; không ghi đè thư mục cũ; xem privacy limitations |
| 17. Khôi phục adapter | Capture đã xong/stop/cancel/đóng GUI | So sánh `iw dev IFACE info`, `ip -j link show dev IFACE`, `nmcli -g GENERAL.NM-MANAGED device show IFACE` với ban đầu; kiểm tra Internet internal | USB managed, link state và NetworkManager ownership được khôi phục; internal không bị thay đổi | Restore được xác nhận, scan tiếp được, không còn helper/capture chạy sau cleanup | Thực hiện Recovery bên dưới; ghi FAIL restoration, chưa merge main |

`/private/path/capture.pcapng` và `IFACE` trong lệnh là placeholder: dùng file và tên USB thực tế, không mặc định wlan0/wlan1.

## Bài lỗi và hủy bắt buộc trước merge

Mỗi hàng dùng cùng mẫu mục tiêu/điều kiện/thao tác/expected/PASS/fail response. Không gỡ package thật trên máy đang dùng chỉ để test; lỗi dependency có thể thử bằng môi trường PATH riêng hoặc mock test.

| Mục tiêu | Điều kiện | Thao tác | Expected / PASS | Nếu FAIL |
|---|---|---|---|---|
| No adapter | Không có USB (internal có thể còn) | Refresh Adapters; thử chọn internal cho capture | Thông báo đúng, không tự đổi internal; capture từ chối Internal | Dừng live, giữ lỗi để sửa |
| Thiếu monitor/unsupported frequency | Card khác không monitor hoặc target 5 GHz với TP-Link 2.4 GHz | Start Capture | Từ chối, không thay đổi card | So sánh iw phy, báo lỗi validation |
| Thiếu quyền/dependency | Hủy Polkit; dùng user không có quyền dumpcap | Start Capture | Lỗi rõ và restore; không có evidence giả | Xác minh state và setup privileges |
| Target không thấy/đổi channel | AP lab tắt hoặc đổi kênh sau scan | Start 10s | NO_EVIDENCE hoặc mismatch channel → PARTIAL; đề xuất scan lại | Refresh scan, không suy ra mạng an toàn/nguy hiểm |
| Stop | Capture 60s đang chạy | Stop and Process sau vài giây | Restore rồi xử lý phần có thật; duration ngắn hơn requested | Kiểm tra lỗi file/dumpcap và adapter |
| Cancel | Capture đang chạy | Cancel Operation | Restore, giữ partial local file; không công bố evidence mới | Xác minh state; dùng Recovery |
| Close | Capture đang chạy | Đóng GUI và xác nhận | Window đợi worker cleanup rồi đóng; internal vẫn online | Recovery; không merge trước sửa |
| USB unplug | Capture đang chạy, AP lab | Rút đúng USB | Lỗi removed/restoration, không đổi internal/replacement; không công bố evidence | Cắm lại USB gốc, Recovery; không coi restore PASS khi USB đang rút |
| Import fallback | Không dùng live hardware | Import permitted wireless PCAPNG; chọn AP; build/export | Pipeline/preview/AI_NOT_CONFIGURED vẫn hoạt động | Kiểm tra TShark/schema, không để lỗi live khóa import |
| Sai file/link-layer | File rỗng, corrupted hoặc Ethernet | Import | Báo lỗi/NO_EVIDENCE, không evidence giả, GUI còn dùng được | Ghi lỗi; thử lại capture hợp lệ |

## Recovery khi USB không khôi phục được

Chờ helper cleanup kết thúc; không thao tác song song trong lúc helper đang khôi phục. Nếu USB đã bị rút, cắm lại đúng card rồi xác định lại interface bằng `iw dev`, `lsusb`, Adapter Details. Không dùng tên interface cũ nếu nay nó thuộc card khác. Chỉ sau khi xác nhận đúng USB rời và không cần giữ kết nối của nó, chạy:

```bash
# Thay YOUR_USB_IFACE bằng interface USB đã kiểm chứng.
USB_IFACE=YOUR_USB_IFACE
sudo ip link set dev "$USB_IFACE" down
sudo iw dev "$USB_IFACE" set type managed
sudo ip link set dev "$USB_IFACE" up
sudo nmcli device set "$USB_IFACE" managed yes
iw dev "$USB_IFACE" info
```

Lệnh recovery đặt managed/up/NM-managed yes cho USB lab thông thường; nếu snapshot trước test khác, khôi phục đúng giá trị đó. Một adapter disconnected không có channel đang liên kết cần khôi phục; NetworkManager sẽ chọn channel khi kết nối hợp lệ sau này. Không đặt channel cho internal, không kill NetworkManager, không thay driver/kernel. Nếu driver từ chối, ngắt/cắm lại riêng USB hoặc khởi động lại máy khi được phép; ghi FAIL/BLOCKED và dùng Import demo.

Chỉ merge Collector vào main sau khi hoàn thành các mục live, stop/cancel/close/restoration và import fallback trên máy thật. Việc tích hợp AI là bước riêng sau acceptance này.
