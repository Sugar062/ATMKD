# Windows manual test cases

Chỉ dòng M00/M01 đã thử; các dòng khác là checklist cần thực hiện sau phase tương ứng. Không tự bật monitor mode, chạy Administrator hoặc scan LAN chưa xác nhận.

| ID | Chuẩn bị/thao tác | Expected | Actual hiện tại | Reference |
|---|---|---|---|---|
| M00 Startup | Venv3.12, DB local riêng; tạo sáu page không scan | Khởi tạo không lỗi | PASS hidden-root smoke; chưa visual usability | Baseline code |
| M01 Nearby | Netsh-only collector, không dashboard device workflow | Trả dữ liệu thực hoặc lỗi rõ |54records; chưa đối chiếu fields | MS scan docs/Netsh baseline |
| M02 No adapter/disabled | Tắt adapter bằng Settings do người dùng thao tác, scan | Adapter unavailable, không rows giả | Not run | MS-SCAN |
| M03 Location denied | Người dùng tắt location permission rồi scan | Explain ACCESS_DENIED/settings, không elevate | Not run | MS-LOCATION |
| M04 Native freshness | Router lab, scan lần lượt thay channel/security theo quyền quản trị | Chờ callback; timestamps/fresh/cache rõ; không kết luận từ cache | Not run | MS-SCAN/BSS |
| M05 Repeated/hiddenSSID | Hai BSSID cùng SSID và hidden labSSID | Hai AP riêng; hidden không tăng risk | Not run | LOCAL-02; criteria |
| M06 RSN/PMF | Router knownWPA2/3Only/Transition/OWE, đối chiếu config/capture | Mode/profile/cipher/PMF đúng hoặc Unknown giải thích | Not run | WFA-WPA3-V4; RFC-8110 |
| M07 Device scope | Xác nhận quyền labLAN/interface/subnet; chọn AP khác connection | Chỉ quét đúng connected scope; selected khác không gán devices | Not run; không có active LAN scan audit | NMAP/SCAPY/scope |
| M08 Missing tools | TShark/Nmap absent hoặc file invalid/Ethernet capture | Feature unavailable/insufficient metadata, rules vẫn chạy | Tool PATH absence observed; workflow not run | TSHARK/NPCAP |
| M09 Manual conflict | Nhập field trái observed, source unverified | Giữ cả hai/UNKNOWN dependent rules; resolve có reason | Not run | Design schema |
| M10 API errors/privacy | Key/model/URL thật do người dùng cấu hình; preview target | Không gửi trước confirm; lỗi key/time/quota rõ, rules không mất | Not run; chưa gọi AI | AI design |
| M11 History/migration | Copy database cũ; backup; migrate; lưu assessment rồi đổi evidence | Không mất dữ liệu, old snapshot giữ nguyên/version; failure rollback | Not run | DB design |
| M12 Reports | Assessment dài/Unicode/notes có markup/formula; path lỗi | PDF/CSV/JSON đúng, no secrets, lỗi rõ; render đủ trang | Not run | Report design |
| M13 UI/cancel | Scan/import/API, đổi page/cancel/close/resize | Không freeze/stale widget update; clean worker resources | Not run | Architecture |

Nhóm ghi OS/build, Python/package/tool/driver version, interface, lab router/config và observation time trong biên bản private. Không đưa SSID/BSSID/MAC/IP hoặc keys thật vào Git. Phân biệt static fixture đúng với đối chiếu router thật; expected security theo catalog đã duyệt, không lấy nhãn của app khác làm tiêu chuẩn tuyệt đối.

## Case bổ sung v0.2 (chưa chạy)

| ID | Thao tác sau triển khai | Expected |
|---|---|---|
| M14 Quick | Scan và chọn BSSID, không điền router form | Chạy9Q;9A NOT_ASSESSED; không tự quét LAN |
| M15 Advanced một phần | Chỉ nhập default admin status | Vẫn đánh giá/lưu, reported finding và UNKNOWN cho phần thiếu |
| M16 Legacy dedup | Fixture WEP+WEP hoặc WPA+TKIP | Một legacy group, không cộng severity |
| M17 Hardening | WPA2 PMF0/0 hoặc1/0 hợp lệ | PASS+gợi ý, severity=null; không gọi vi phạm WPA2 |
| M18 Policy/privacy | Nhập min_length policy, unique/common flags, web transport | Chỉ policy findings; không có ô password thật hoặc secret trong AI preview |
| M19 AI context | Cùng findings, context home/public | Giải thích/ưu tiên theo context nhưng giữ rule/group/severity/risk |


## Kiểm thử bổ sung sau tích hợp

M20: chạy app.py trênWindows; xác nhận8pages và không cóscan/API khi khởi động. M21: scanNative/Netsh, chọnBSSID, Quickrules/history/export, đối chiếu source/freshness. M22: tạo ManualTarget00:11:22:33:44:55, import metadata.synthetic.json/CSV; ghi rõ synthetic, Advancedpartial vẫn chạy. M23: key/model/timeout/rate-limit lỗi không xóa rules; không gửi request khi hủy preview. M24: LocalDevices chọnBSSIDkhác connected bịchặn; cópermission/subnetmatch mới scan. M25: invalidcapture/TSharkmissing báo lỗi, CSV/manual vẫn dùng. M26: verify backup trước migrate DBcopy và restorehistory. M27: resize/DPI/closebusy/cancelscan. M28: credentialpersistence thật chỉ khi user tự cấu hình, không ghi key vào log/SQLite.

Đã chạy: hidden8pages/workerpipeline, NativeNetshlive22,22Quicksave/reopen, exportsynthetic. Còn pending: actualprovider/humanrubric, Npcap/TShark/Nmap live, disabled/locationdenied và đầyđủUAT/DPI. Không đánh dấu pending là pass.
