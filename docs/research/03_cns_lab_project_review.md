# Review — Wi-Fi Security Analyzer/Auditor

`LOCAL-11`, nhóm E. CNS Lab Project Report, Sri Indu College of Engineering and Technology, Hyderabad; niên khóa 2024–2025. Tên bìa: T. Sai Tharun, N. Maneeha, N. GopiKrishna, T. Venakat Prathap Reddy (giữ cách viết bản gốc; certificate có biến thể). Không có DOI/giấy phép mã nguồn được xác nhận.

Đọc toàn bộ text và render/xem đủ 44 trang, phóng lớn class diagram trang 18 và output trang 34. PDF 35–44 chỉ có số trang in 31–40, không là ảnh scan bị lỗi OCR. Vì vậy không bịa các phần missing.

| Hạng mục yêu cầu review | Nội dung thực tế, trang PDF | Đánh giá |
|---|---|---|
| Abstract | 3 | Giới thiệu scan/analyze/report nhưng trộn rogue AP, password strength và IDS |
| Introduction | 5–7 | Mục tiêu và lý do đánh giá; không chứng minh mọi khả năng quan sát |
| Problem Statement/Objectives | Không thấy mục riêng; diễn giải trong 5–10 | Không tự dựng mục từ TOC |
| Existing/Proposed System | 8–11 | Proposed có ML/IDS/auto remediation; ngoài phạm vi dự án này |
| Feasibility/Methodology | 12–14; quy trình 25–27 | Nhiều khẳng định tính khả thi, chưa có benchmark hardware/driver |
| Architecture/UML | 15–19 | Use-case Home Owner/Sensor/Base Station/SMS; class có Camera/BuildingControl; sequence có IDS/prevention/learning — lệch với code CLI |
| Modules | 20–22 | Danh sách chức năng dự kiến, không chứng minh đã triển khai |
| Environment/Implementation | 23–26 | Nêu nhiều lựa chọn công nghệ; không phải manifest dependency cố định |
| Source code | 31–33 | pywifi, interface đầu tiên, sleep(3), mapping AKM đầu tiên, console output |
| Screenshots/output | 34 | Một ảnh report với HomeWiFi/WPA2, CoffeeShopWiFi/WPA, OpenNetwork; không đủ xác minh dữ liệu thực |
| Results | 29–31 | Summary phần lớn nói “expected”; ví dụ 12 networks/8 secure không có log xác thực |
| Testing | 27–29 | Có danh mục functional/nonfunctional/cross-tool validation; thiếu kết quả đo theo từng test |
| Conclusion | Có đoạn trong Introduction 7, không thấy chương kết luận cuối riêng | Không tạo chương thiếu |
| References | Không thấy danh mục cuối; 35–44 trống ngoài số trang | Không dùng làm chuẩn chính thức |

## Điểm có thể áp dụng và cần cải tiến

Kế thừa ý tưởng quy trình scanning → parsing → analysis → report, trình bày theo network, timestamp/interface và khuyến nghị rõ ràng. Phương pháp cross-verification đáng giữ nhưng cần expected results độc lập và ghi actual/pass/fail.

Không sao chép code: chưa xác minh license; interface `[0]` có thể lỗi khi không adapter; sleep cố định không chứng minh scan mới hoàn tất; chỉ đọc AKM đầu tiên bỏ mixed suites; mapping có constant WPA3 chưa kiểm chứng phiên bản pywifi; không kiểm tra pairwise/group/PMF/evidence. Nhận định “Safe for general use” chỉ từ WPA2 không được kế thừa.

RSSI mạnh không chứng minh bảo mật, RSSI biến động không chứng minh intrusion; plaintext/Open khác OWE. Password/default credentials/firmware không suy ra từ nearby scan. Kiểm chứng các giới hạn bằng Microsoft Native API, RFC-8110, WFA v4.0 và NIST-153. Các mục ML, IDS, packet injection, SMS/email và tự đổi cấu hình bị loại khỏi thiết kế của Secure Wave AI Edition.

Đóng góp có thể bảo vệ của nhóm là cách quản lý evidence/conflict/missing, phiên bản rule/snapshot và AI giải thích có kiểm tra, không phải tuyên bố “dự đoán tấn công bằng AI” hoặc sao chép một đồ án khác.
