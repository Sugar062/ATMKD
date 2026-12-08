# Phase 0 — Repository Audit

## Mục tiêu và kết quả

Đã kiểm tra workspace, clone repository gốc, xác nhận Git sạch, đọc license/dependencies/README, phân tích module và test. Không phát hiện thay đổi chưa commit để bảo toàn trong clone mới. Baseline commit và phân loại KEEP/IMPROVE/REFACTOR/ADD/REMOVE: [repository analysis](../archive/01_repository_analysis.md).

11 PDF/591 trang truy cập được; ZIP CRC tốt, chín bản giải nén khớp hash. Chưa coi kiểm kê là nghiên cứu hoàn tất. [Reference inventory](../research/00_reference_inventory.md). Không có blocker nghiêm trọng ngăn Phase 1.

## Research và quyết định

Nguồn phase này là mã nguồn/README/MIT/OUI attribution và metadata tài liệu. Code chứng minh có 7 bảng SQLite, 6 pages, Netsh/Scapy/history/report; không có AI/Native API/import. Kế hoạch bảo toàn entry point tránh xung đột `app.py`/package `app`. Scoring hiện tại thiếu căn cứ nên chưa được thông qua cho AI Edition.

## File thay đổi

Thêm `docs/01_repository_analysis.md`, `research/00_reference_inventory.md`, `research/reference_inventory.json`, `IMPLEMENTATION_PLAN.md`, báo cáo phase và `phase_0_test_results.json`. Thêm `tools/baseline_audit.py`, `tools/inspect_references.py`, `requirements-audit.txt` để tái lập audit. Sửa `.gitignore` bảo vệ `.local/` và venv audit. Không sửa/xóa mã ứng dụng, DB schema hoặc test gốc. Manifest/fetch helper research phục vụ Phase 1.

## Kiến trúc và luồng hiện tại

```mermaid
flowchart TD
  A[app.py] --> B[Logging and SQLite bootstrap]
  B --> C[MainWindow]
  C --> D[Dashboard worker]
  D --> E[Netsh scanner]
  D --> F[Current network device discovery]
  E --> G[Legacy security and risk engine]
  F --> G
  G --> H[Repositories and scan history]
  H --> I[after callback and tables]
  H --> J[PDF or CSV reports]
```

GUI hiện kiêm orchestration; core nhận NetworkRecord và trả assessment, repository ghi SQLite. Audit helper dùng DB riêng và chặn subprocess khi tạo pages nên không kích hoạt discovery nói trên.

## Kiểm thử và cách chạy lại

```powershell
uv venv .venv-phase0 --python 3.12
uv pip install --python .venv-phase0\Scripts\python.exe -r requirements.txt -r requirements-audit.txt
.venv-phase0\Scripts\python.exe tools\baseline_audit.py
.venv-phase0\Scripts\python.exe -X utf8 tools\inspect_references.py --course C:\Users\SUGARLAP\Desktop\lt_atmkd --downloads C:\Users\SUGARLAP\Downloads
git diff --check
git status --short
```

53 passed / 0 failed / 0 skipped, 1.99s. GUI smoke: tạo sáu pages bằng hidden root, event loop ngắn, không thao tác người dùng/quét thực tế. Kết quả máy đọc: [phase_0_test_results.json](phase_0_test_results.json); logs/JUnit/DB local nằm `.local/audit/`. Đã kiểm tra Git diff, chỉ additions/audit ignore; không commit/push.

Bổ sung kiểm tra Netsh riêng khi nghiên cứu capability: thu 54 bản ghi BSSID thật trên Realtek RTL8852BE; không gọi device discovery. [Hardware probe đã ẩn định danh](phase_0_hardware_probe.json). Chưa đối chiếu từng field, độ mới của cache hoặc số AP vật lý duy nhất; chưa kiểm chứng Native API.

## Giới hạn và hướng dẫn thủ công

Scapy import cảnh báo không có libpcap provider; TShark/Nmap chưa thấy trong PATH. Ngoài kiểm tra Netsh riêng nêu trên, chưa kiểm chứng Native scan, Npcap, exports, error dialogs hoặc resize trực quan. Có thể tự mở app bằng `.venv-phase0\Scripts\python.exe app.py` để xem UI; **chưa bấm Scan Networks hoặc mở chi tiết mạng đang kết nối trước khi xác nhận quyền quét LAN**, vì legacy tự chạy discovery. Phase 3 sẽ tách thao tác này.

Browser tool lỗi HTTP 400; HTTP trực tiếp vẫn dùng được. Một số nguồn 403/timeout sẽ ghi trong research ledger. Tiếp tục Phase 1 với tài liệu đã tìm được và nguồn ngoài; Phase 2 chỉ sau khi nghiên cứu đủ căn cứ và dừng checkpoint.
