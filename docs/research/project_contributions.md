> Cập nhật triển khai: Native/Netsh đã chạy thật; evidence/rules/AIadapter/history/GUI/reports đã nối. Giá trị AI chưa được thực nghiệm provider/humanratings nên không tuyên bố tăngaccuracy.

# Khoảng trống và đóng góp dự kiến

Đây là đóng góp hệ thống của nhóm, chưa có bằng chứng một phương pháp hoàn toàn mới. Tính năng dự kiến không được ghi là kết quả đã triển khai.

1. **Analyzer giải quyết gì?** Survey LOCAL-10 và trang vendor cho thấy mục tiêu phổ biến là coverage/channel/signal/troubleshooting, cùng một phần nhãn security và device inventory.
2. **Nhóm performance:** NetSpot/Ekahau/WiFi Heat Map/Opensignal/nPerf và phần channel của inSSIDer/Acrylic tập trung coverage hoặc chất lượng kết nối. Không suy ra risk từ heatmap/RSSI.
3. **Nhóm có security support:** Wireshark/TShark decode protocol; Acrylic/inSSIDer hiển thị security/configuration; Kismet có WIDS nhưng phần đó không tích hợp. Các khả năng không đồng nhất và phụ thuộc hardware/edition.
4. **Baseline đã có:** Netsh/AP table, legacy assessment, localARP, OUI, Tkinter, SQLite snapshot/history/comparison, network/device PDF+CSV, history CSV, 53 tests.
5. **Hạn chế:** thiếu evidence/source/version, missing/conflict, NativeAPI, import/manual, AI; scoring tùy ý và device heuristics; consent/interface chưa chặt.
6. **Cải thiện trên Windows:** Native BSS/IE + Netsh fallback, permission/capability errors, adapter scope, async worker; không cần monitor cho đường cơ bản. Nhiều fields router vẫn phải manual/import.
7. **Rules:** Có điều kiện minh bạch, offline/repeatable, link reference/evidence, xử lý Unknown; không cần quota/API để ra finding.
8. **AI:** Có thể tổng hợp/giải thích/ưu tiên hành động bằng tiếng Anh dựa trên evidence, hỏi thông tin còn thiếu. Lợi ích phải đo bằng rubric, không tự tuyên bố tăng accuracy. Rules giữ quyền quyết định kết quả.
9. **Nhiều nguồn:** BSS IE sâu hơn Netsh, capture bổ sung khi hợp lệ, cấu hình router cung cấp fields không quảng bá. Nguồn không được ghép khác target/thời điểm một cách mù quáng.
10. **Thông tin chưa xác minh:** Unknown không false; manual không verified; quảng bá không cấu hình đã xác thực. Giữ xung đột giúp tránh báo cáo “an toàn” do thiếu dữ liệu.
11. **Đóng góp cụ thể đề xuất:** evidence schema/merge/traceability; profile-aware deterministic catalog; snapshot/version history; adapter Windows có capability; import preview; AI với redaction/ID checks; report phân biệt observed/reported/imported/AI; thực nghiệm A/B có đánh giá con người.

| Loại đóng góp | Thành phần |
|---|---|
| Kế thừa | UI palette/navigation/widgets, Netsh command, SQLite repository pattern, OUI attribution, history/ReportLab/CSV |
| Cải tiến | Parser locale/errors, consent/interface, async queue, DB transactions/migrations, report evidence/limitations |
| Phát triển thêm | NativeAPI/RSN, evidence/manual/import, registry/rules, multi-provider AI và secure key, assessment snapshots |
| Tích hợp | Thu thập → normalization → evidence → rules → AI → history/report |
| Phương pháp | Phân loại minh bạch có giới hạn và người dùng duyệt; missing/conflict/completeness độc lập severity |

Đo lường đóng góp cuối kỳ bằng test độc lập, cấu hình router đối chiếu và AI rubric; không dùng chính output engine làm expected answer. Truy vết: research matrix, NIST-153/30, WFA v4.0, Microsoft, RFC-8110.
