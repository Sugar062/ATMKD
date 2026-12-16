# Tiến độ khắc phục Passive và Connected Assessment

> Superseded by ghi chép điều tra cục bộ on 2026-12-16 at HEAD `b564000`. The historical RX-URB root-cause claim below is **not proven**. A new independent RX-zero Monitor run ended with 32 RX URB cancellations, and the old kernel-version list conflates a stop-worker use-after-free with the later RX-pool recovery series. See ghi chép điều tra cục bộ. Historical measurements below are retained as reported, not revalidated results.

Cập nhật lần cuối: 2026-12-16 (phiên điều tra RX). Nhánh `feature/advanced-passive`, HEAD `0e00d1a`.

## Trạng thái hiện tại

- USB `USB thử nghiệm`: Managed, disconnected, NetworkManager state 30.
- `wlp2s0`: connected, default route IPv4 qua `wlp2s0`, DNS không đổi.
- AP lab `AP thử nghiệm` (BSSID `BSSID đã ẩn`) đã bật lại nhưng **đổi sang kênh 1 / 2412 MHz** (trước đây 2462 MHz). Các phép thử dưới đây dùng 2412 MHz theo scan hiện tại.
- Không còn tiến trình `dumpcap`/helper chạy nền.
- Kết luận: **NOT-READY**. Nguyên nhân đã xác định là lỗi driver `rtl8xxxu` (RX URB pool), không phải lỗi tầng ứng dụng.

## Đã hoàn thành trong phiên này

1. Đọc lại hai tài liệu tiến độ/báo cáo, không reset/revert thay đổi cũ.
2. Kiểm thử độc lập với ứng dụng bằng `iw`, `ip`, `tcpdump`, `nmcli` (không dùng Collector):
   - 5 chu kỳ Managed → Monitor → Managed trên AP lab: **2/5 chu kỳ nhận Beacon** (14 và 14 Beacon), **3/5 chu kỳ RX 0** (0 Beacon, RX delta 0, URB delta 0).
   - Trong chu kỳ lỗi, interface vẫn `type monitor`, `UP`, đúng kênh 2412 MHz, đúng MAC; chỉ đường nhận frame bị dừng.
   - Khi RX 0, thử phục hồi tuần tự: retune cùng tần số → 0; retune HT20 → 0; đổi kênh rồi quay lại → 0; xóa/tạo lại monitor interface → 0; unbind/rebind riêng interface USB qua sysfs → 0; USB reset → 0 ở một lần, 9 Beacon ở lần khác; reload module `rtl8xxxu` → 12 Beacon ở một lần, 0 ở lần khác.
   - Kết luận: **không có phương án phục hồi nào tất định** ở tầng ứng dụng. USB reset và reload driver chỉ đôi lúc có tác dụng, không đủ tin cậy.
3. Xác định nguyên nhân gốc:
   - `rtl8xxxu` giữ pool 32 RX URB; lỗi completion tạm thời (EPROTO/EILSEQ/ETIME/EOVERFLOW/ECOMM/ENOSR) hoặc lỗi submit (ENOMEM/EAGAIN) làm giảm pool. Khi còn ≤8 URB, completion chỉ đưa request vào pending list mà không đạt ngưỡng schedule worker; không còn request in-flight và không có worker → RX dừng hẳn dù monitor mode vẫn đúng.
   - Module đang cài (`7.0.0-44-generic`) chỉ có symbol cũ `rtl8xxxu_queue_rx_urb`, `rtl8xxxu_rx_urb_work`, `rtl8xxxu_submit_rx_urb`; không có error-list/retry path của bản vá upstream. Chuỗi `failed to requeue urb with error %i` khớp mã chưa vá.
   - Bản vá upstream: series “wifi: rtl8xxxu: keep RX requests available across transient errors” (v4, 2026-09-21), gồm free RX skb khi submit lỗi, unwind startup, và preserve RX requests qua lỗi recoverable. Các CVE liên quan được vá trong các nhánh 6.12.109+/6.18.50+/7.2.4+/7.3.6+/7.4-rc1; kernel 7.0.0-44 hiện **chưa có** các bản vá này.
   - Nguồn: [patch series v4](https://patchew.org/linux/20260921-codex-rtl-rx-v3-submit-v4-0-eeb09fe8f791@khu.ac.kr/), [CVE-2026-80947](https://www.cve.org/CVERecord?id=CVE-2026-80947), [EUVD-2026-139360](https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-139360).
4. Kiểm tra trạng thái trước/sau một phiên Connected thật (dùng worker Connected của ứng dụng, mật khẩu nhập trực tiếp qua hộp thoại desktop, không lưu):
   - Kết quả: `completed`, `verified`, BSSID đúng.
   - Trước và sau giống nhau: USB Managed/disconnected, NM state 30, supplicant interface `disconnected`, không còn profile tạm, `wlp2s0` và default route/DNS không đổi.
   - Journal ghi nhận deauth cục bộ, `supplicant interface state: completed -> disconnected`, DHCP mất lease. Vậy NetworkManager và supplicant giải phóng USB đúng; đây không phải nguyên nhân RX dừng.
5. Không sửa mã ứng dụng, không thêm retry/timeout để che lỗi, không thay kernel/driver.

## Công việc còn lại

- Cần kernel có bản vá `rtl8xxxu` RX URB (Ubuntu HWE 7.3.6+/7.4+ hoặc bản backport tương đương) hoặc dùng adapter Wi-Fi USB khác có driver không bị lỗi này. Việc đổi kernel cần sự đồng ý của người dùng.
- Sau khi có kernel/driver đã vá, chạy lại 3 chu kỳ P→C→P, 3 chu kỳ C→P→C, rồi toàn bộ ma trận nghiệm thu (5 Passive, 5 Connected, hủy, phục hồi).
- Chưa chạy lại ma trận trong phiên này vì chưa sửa được nguyên nhân gốc; chạy tiếp chỉ lặp lại lỗi đã biết.

## Bước tiếp theo

- Đề xuất người dùng chọn: (a) nâng kernel Ubuntu lên bản có bản vá, (b) dùng adapter USB khác, hoặc (c) chấp nhận NOT-READY cho đến khi có bản vá. Không tự ý đổi kernel.
