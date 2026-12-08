# Hướng dẫn sử dụng AI Edition V2

## Cài và chạy

Cần Windows, Python3.12+ có Tkinter. Không cần chạy Administrator:

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe app.py
```

Trong workspace đã kiểm thử: `.venv-phase0/Scripts/python.exe app.py`. Giữ nguyên vị trí database và virtual environments. Không tự cài Npcap/TShark/Nmap.

## Quy trình chính

1. **Wi-Fi Scanner → Scan Networks**. All interfaces cho phép Native Wi-Fi và Netsh fallback. Chọn một BSSID; cùngSSID khácBSSID là các access point riêng.
2. **Network Details** chia General/Security/Signal/Data Source. Signal quality là %, RSSI là dBm. Unknown không có nghĩa Disabled; View Raw Data chỉ dành cho kỹ thuật.
3. **Analyze Selected** mở Assessment. Chọn Quick9checks hoặc Advanced18checks. Network use là ngữ cảnh tùy chọn, không tự hạ mức rủi ro.
4. Nếu cần, mở **Manual Input** hoặc **Import Data** ngay trong Assessment. Không cần biết hết cấu hình quản trị và không nhập mật khẩu thật.
5. Nhấn **Analyze Network**. Các bước Preparing Data → Evaluating Security Rules → Saving Results chạy nền. Kết quả sơ bộ được lưu và hiển thị Overview.
6. Nếu bật **Include AI Analysis** và đã cấu hình provider, xem preview endpoint và dữ liệu đãẩn địnhdanh, rồi chọn Send This Analysis hoặc đóng để bỏqua. Thanh progress dừng khi chờ xác nhận. APIlỗi vẫn giữrules; **Retry AI Analysis** không quét/chạy lại rules.
7. Overview giải thích bằng ngôn ngữ dễ hiểu. Technical Details giữ18RuleID/status/severity/evidence/source/refs. Không coi hardening/observationPASS là chứng nhận an toàn.
8. **Assessment History** có AssessmentHistory và ScanHistory. Chọn đúngrecord để View/Compare/Preview/Export/Delete. Export không phụ thuộc selection của trang khác.

## Kết quả cần hiểu

- High/Medium/Low Risk chỉ xuất hiện khi có requirement findings tương ứng, sau khi gộp vấn đề trùng.
- No Risk Findings Detected chỉ trong phạm vi đủ được kiểm tra.
- No Risk Findings Detected in Available Data kèm cảnh báo khi còn thiếu thông tin.
- Insufficient Evidence khi chưa có đủ bằng chứng có ý nghĩa.
- Risk=null không tự làLOW. Completeness là mứcđộđầyđủ, không là phầntrămantoàn. PASS không có nghĩa completely safe.
- PMF tùy chọn ởWPA2 là improvement; WPSadvertisement cần xemsettingPIN, không tự làlỗhổng.

## Manual và Import

ManualInput chia nhóm password policy/admin/WPS/firmware/guest/isolation/remote/Enterprise; có nhómsecuritydetails khi cần. Dùng bộ chọn nhóm nếu các tab không đủ chỗ. Unknown có thể bỏtrống; Verified phải có note nguồn. Minimum12 là **policydựán**, không phải nhập actualpassword.

Tạo ManualTarget chỉ tạo danh tính, nên 0evidence là bìnhthường trước khi thêmdata. Nếu giữmọiôUnknown, app báo chưa thêmevidence thay vì imlặng.

ImportCSV/JSON/PCAP/PCAPNG≤10MB: SelectFile → Preview → ConfirmTarget → Import. CSV mặcđịnh5cột bssid,field_name,value,observed_at,information_basis; cómappingcột. App báomatched/skipped/imported/conflicts;0matchingrecords cólýdo. Không trộnBSSIDkhác. TSharkkhôngcó thìCSV/JSON/manualvẫndùng. Khôngnhậnrouterbackupchứasecrets.

## AI và thiết bị

Xem [API Configuration](api_configuration.md). Không tự đọc Codexconfig bênngoàiworkspace; người dùng chủđộngchọnTOML, previewchekey/header, xácnhậnmớinhậpform. SavekhônggọiAPI; FetchModels/Test/Analyze đều cóconfirmationtrướckhigửicredentials.

LocalDevices là actionriêng: ReadConnectedScope → exactconnectedBSSID → xácnhậnquyền/subnet → Scapy hoặcNmaptùychọn. Unrecognized/port/vendor không làattackverdict.

## Tự thử an toàn

Không làm yếu Wi-Fi thật. Dùng fixtures rõnhãnSYNTHETIC và database.demo riêng:

```powershell
.venv-phase0/Scripts/python.exe tools/demo_scenario.py wpa2-pmf-improvement
.venv-phase0/Scripts/python.exe tools/demo_scenario.py open-wifi
.venv-phase0/Scripts/python.exe tools/demo_scenario.py wpa2-legacy-cipher
.venv-phase0/Scripts/python.exe tools/demo_scenario.py wpa3-pmf-mismatch
.venv-phase0/Scripts/python.exe tools/demo_scenario.py advanced-missing-data
```

NhấnAnalyzeNetwork, IncludeAI mặcđịnhtắttrongdemo. CáccaseAIerror/successdùngmockHTTP: `python -m pytest -q tests/test_upgrade_workflow_ui.py -k "success or error"`. Chỉgọiproviderthậtsaukhingườidùngnhậpkeyvàxácnhậnrequest.
