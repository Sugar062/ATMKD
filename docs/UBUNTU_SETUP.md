# Ubuntu native setup

Nền tảng bảo vệ đồ án: Ubuntu 24.04 LTS máy thật, desktop session, Python 3.12 mặc định. Mã nguồn cần Python >= 3.11 (`tomllib`). Không dùng WSL, VM hoặc Docker. Chưa có kết quả kiểm thử phần cứng Ubuntu cho branch này.

## Lấy mã nguồn và cài đặt

```bash
git clone --branch feature/linux-collector https://github.com/Sugar062/ATMKD.git
cd ATMKD
bash scripts/setup_ubuntu.sh
bash scripts/run_ubuntu.sh
```

Nếu đã clone:

```bash
git fetch origin
git switch feature/linux-collector
git pull --ff-only origin feature/linux-collector
bash scripts/setup_ubuntu.sh
```

Setup chạy từ bất kỳ working directory nào, tự chuyển về repository. Chạy bằng tài khoản desktop thường. Script chỉ dùng sudo để cài gói hệ thống và helper có chủ sở hữu root; tạo `.venv` và cài `requirements.txt` bằng tài khoản thường. Không cài model, driver, kernel, policy cấp quyền không mật khẩu hoặc quyền cho toàn bộ Python/GUI.

Các gói: python3, python3-venv, python3-tk, tshark (kèm dumpcap), iw, iproute2, usbutils, network-manager, policykit-1. Cần Internet để apt/pip hoạt động. Ubuntu 22.04 Python mặc định 3.10 không phải môi trường hỗ trợ của hướng dẫn này; script thông báo phiên bản không phù hợp, không thêm PPA.

## Quyền capture, thiết lập một lần

Nếu gói Wireshark hỏi cho phép non-superusers capture, chọn Yes. Nếu kiểm tra cuối setup báo thiếu quyền:

```bash
sudo dpkg-reconfigure wireshark-common
# Chọn Yes cho non-superuser capture.
sudo usermod -aG wireshark "$USER"
```

Đăng xuất desktop rồi đăng nhập lại; sau đó:

```bash
bash scripts/setup_ubuntu.sh --check
bash scripts/run_ubuntu.sh
```

Không dùng `sudo python app.py`, không chmod 777, không cấp capabilities cho Python hoặc TShark. Thành viên nhóm wireshark có quyền capture; chỉ thêm người dùng đáng tin và được phép thu thập trên máy lab. Cơ chế này theo [Wireshark Capture Privileges](https://wiki.wireshark.org/CaptureSetup/CapturePrivileges).

## Quyền đổi monitor mode

GUI gọi `pkexec /usr/bin/python3 -I /usr/local/lib/secure-wave/linux_monitor_helper.py --session-v2 IFACE FREQ SECONDS`. Polkit có thể yêu cầu xác thực quản trị một lần khi bắt đầu phiên. Việc khởi tạo lại USB và khôi phục đều nằm trong phiên này. Không có lệnh tùy ý hoặc đường dẫn output nào được truyền vào helper. Helper được cài root:root 0644 trong thư mục root:root 0755; `-I` không import mã Python từ repository hay PYTHONPATH.

Helper chỉ nhận một USB Wi-Fi rời, ở managed mode, chưa kết nối và không có route IPv4/IPv6. Từ chối radio có nhiều interface. Lưu mode, link flags, MAC, sysfs device identity và NetworkManager ownership. Chỉ đổi interface đã chọn, xác minh monitor/frequency, trả adapter về managed và ownership ban đầu khi EOF, hết hạn, có lỗi hoặc signal xử lý được. GUI đợi cleanup khi đóng. Không thể khôi phục thiết bị đã bị rút, mất điện, kernel treo hoặc helper bị SIGKILL; xem bài recovery trong Hardware Test.

Card tích hợp giữ Internet. Tắt tự động kết nối cho profile trên USB trong Ubuntu Network Settings và disconnect USB trước capture; không tắt NetworkManager toàn hệ thống. Các AP vẫn có thể được scan khi USB ở managed mode.

## TP-Link TL-WN722N V2

Kiểm tra trong GUI Adapter Details: USB, VID:PID `2357:010c`, driver thực tế, bands/channels và Monitor Mode capability. Nhãn product/vendor do sysfs cung cấp có thể khác tên thương mại. Ứng dụng không giả định tên `wlan1` và không dựa riêng vào tên TP-Link để xác nhận capability. Card RTL8188EUS này dùng mục tiêu 2.4 GHz; không chọn AP 5/6 GHz.

Nếu không nhận card: kiểm tra cổng USB, `lsusb`, `iw dev`, `iw phy`; không cài driver ngẫu nhiên. Import Capture vẫn dùng được dù live hardware không hoạt động.

## Kiểm thử phần mềm trên Ubuntu

```bash
.venv/bin/python -m pytest -q
# Chỉ khi sở hữu capture tham chiếu được phép sử dụng:
COLLECTOR_TEST_CAPTURE=/private/path/wifi_test.pcapng .venv/bin/python -m pytest tests/test_wifi_capture_regression.py -q
```

Không đặt capture hoặc bundle riêng tư vào Git. Xem [Hardware Test](UBUNTU_HARDWARE_TEST.md), [Collector Guide](LINUX_COLLECTOR_GUIDE.md), [Test Report](TEST_REPORT.md).
