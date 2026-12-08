# Review — A Comprehensive survey of WiFi Analyzer Tools

`LOCAL-10`, nhóm B. Jivthesh M R, Gaushik M.R, Adarsh P, Heshan Niranga GD, Sethuraman N Rao; GCAT 2022; DOI [10.1109/GCAT55367.2022.9972040](https://doi.org/10.1109/GCAT55367.2022.9972040). Bài báo đã đọc đủ PDF 2–9 (trang in 1–8), kể cả references; trang 1 là cover ResearchGate. Crossref đối chiếu title/DOI và ngày conference 07/10/2022; cover ghi tháng 12 là thời điểm upload, không đổi năm hội nghị.

Đã render và kiểm tra tất cả chín trang. **Không có bảng so sánh, hình hoặc biểu đồ định lượng** trong bản cung cấp; nội dung so sánh là danh sách Features/Pros/Cons. Không tự tạo tên Table/Figure để trích dẫn.

## Nội dung và mức độ chứng minh

§I–II giới thiệu phân tích Wi-Fi theo AP/channel/signal/security labels. §III khảo sát 14 mục desktop/web, §IV 14 mục mobile, §V–VI lợi ích/yêu cầu, §VII hạn chế usability/cost/device identification, §VIII kết luận và 32 references. Cách tổng hợp chủ yếu mô tả tính năng/nhận xét, không có thí nghiệm đồng nhất adapter/OS/phiên bản hay confusion matrix cho bảo mật. Việc xếp NetSpot tốt nhất không đủ để kết luận accuracy cao nhất.

Bài báo hữu ích cho yêu cầu chọn AP, biểu diễn bảng, history, report và sự cần thiết giảm quyền/dữ liệu nhạy cảm. Phần lớn công cụ phục vụ troubleshooting, channel/coverage, không định nghĩa quy trình đánh giá cấu hình có evidence ID và rule version. Một số công cụ có packet/security analysis, nhưng không thể đồng nhất tất cả với auditor.

## Bảng đối chiếu đủ các mục được nêu

Các đặc tính dưới đây là nội dung khảo sát **năm 2022**, không là cam kết hiện trạng 2026. `Base` = repository commit 90c408a: Netsh/AP table, heuristic security, ARP local, history/PDF/CSV; không heatmap/IDS/speed-test.

| Mục trong bài | PDF/section | Trọng tâm được mô tả | So với Base / quyết định |
|---|---|---|---|
| SolarWinds | 3, III.A | Monitoring/reporting | Base nhỏ/local; không tích hợp platform |
| Omnipeek | 3, III.B | Packet/flow/VoIP | Base không decode frames; chỉ học cách hiển thị metadata |
| NetSpot desktop | 3, III.C | Survey/heatmap/channel | Giữ AP selection; không heatmap |
| Acrylic WiFi | 3–4, III.D | Analyzer/monitor metadata | Dùng làm đối chiếu, không tích hợp |
| WiFi Heat Map | 4, III.E | Coverage mapping | Ngoài scope security |
| NETGEAR WiFi Analytics | 4, III.F | Signal/channel | Performance không tăng risk |
| MetaGeek inSSIDer | 4, III.G | Channel/AP/snapshots | Base có history BSSID; cải thiện snapshot evidence |
| WiFi Analyzer | 4, III.H | Channel/signal graph | Tên app chưa đủ định danh vendor; không suy ra features |
| PRTG | 4, III.I | Sensors/SNMP/alerts | Không xây monitoring system |
| Vistumbler (bài viết “Vistumber”) | 4–5, III.J | Native API/Netsh/GPS/export | Cơ sở khảo sát cho Windows adapters; không GPS |
| Wireshark | 5, III.K | Live/offline packet decode | Base chưa import; chọn TShark offline metadata |
| Colasoft Capsa | 5, III.L | Protocol/flow/network analysis | Không sao chép traffic analytics |
| Ekahau HeatMapper | 5, III.M | Coverage/site survey | Không xây site survey |
| LizardSystems Wi-Fi Scanner | 5, III.N | AP/IE/radio/security labels | Học hiển thị IE/missing data; chưa tích hợp |
| NetSpot mobile | 5, IV.A | Discover/survey/speed | Windows cố định, không mobile app |
| Opensignal | 5–6, IV.B | Cellular/speed/coverage | Ngoài scope |
| WiFi Monitor | 6, IV.C | BSSID/channel/RSSI/plots | Kế thừa table; không bandwidth plots |
| Fing | 6, IV.D | LAN devices/troubleshooting | Chỉ connected authorized scope; unknown khác malicious |
| AirMagnet WiFi Analyzer PRO | 6, IV.E | Enterprise analysis/security | Không IDS; adapter constraints cần kiểm chứng riêng |
| WiFi SweetSpots | 6, IV.F | Throughput theo vị trí | Ngoài scope |
| Network Signal Info | 6, IV.G | Mobile/WiFi signal | Ngoài scope mobile |
| analiti | 6, IV.H | Coverage/speed/channels | Không speed testing |
| nPerf | 6, IV.I | Broadband/cellular performance | Không gửi traffic test Internet |
| WiFi Analyzer and Surveyor | 6–7, IV.J | Channel/survey/reports | Giữ report ý tưởng, không floor plan |
| WiFi Analyzer by Olgar | 7, IV.K | Channel/history/export | Không tự connect open WiFi |
| TP-Link Tether | 7, IV.L | Router management | Chỉ manual input; không điều khiển router |
| NetMonster | 7, IV.M | Cell logging/location | Ngoài scope |
| NETGEAR WiFi Analytics mobile | 7, IV.N | Home signal/channel | Không áp signal thành security |

## Phê bình và cập nhật

References [8] dẫn trang NetApp `network-device-discovery-show`, không phải tài liệu NetSpot; [13] WiFi Analyzer dẫn cùng Paessler như [14] PRTG. Nhiều URL rút gọn, mục trùng lặp và nhận xét quảng bá thiếu phương pháp đo. §III.D mô tả asset/license management rộng hơn chức năng analyzer; không dùng như bằng chứng API hiện hữu. §IV.D vừa “No ads” vừa “ads cannot be stopped” tự mâu thuẫn.

Đã cập nhật bằng các trang vendor `NETSPOT`, `ACRYLIC`, `INSSIDER`, `VISTUMBLER`, `WIFIINFO` và docs `TSHARK`, `NPCAP`, `KISMET`. Năm 2026 trang Acrylic đề cập WiFi7/6GHz và inSSIDer phân biệt scanner adapter tích hợp với capture hardware; không giữ nhận định chỉ 2.4/5GHz của khảo sát. Tuy nhiên đó vẫn là claims vendor, chưa phải benchmark độc lập trên laptop này. So sánh tools chi tiết ở tài liệu 05.
