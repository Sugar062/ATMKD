# Hướng dẫn đóng góp

- Tạo branch tính năng từ main đã cập nhật bằng `git pull --ff-only origin main`.
- Giữ Input, Compact Input và Output Contract tại phiên bản 1.0.0, trừ khi cả nhóm thống nhất nâng phiên bản.
- Không đưa kết luận Security Rules vào Compact Evidence mặc định.
- Chạy python -m pytest -q và xác thực JSON Schema trước khi tạo Pull Request.
- Chỉ xử lý capture được phép đánh giá.
- Không commit capture, SSID/BSSID thật, key, database cá nhân, log nhạy cảm hoặc model weights.
- Đánh dấu rõ ví dụ synthetic và không gửi ground truth vào inference.
- Giữ tác vụ Tkinter lâu trong worker, tránh thao tác hệ thống trực tiếp từ widget.
