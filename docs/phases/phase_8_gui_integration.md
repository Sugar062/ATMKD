# Phase 8 — GUI Integration

## Objective và Results

Giao diện tiếng Anh dùng được cho toàn bộ luồng chính, kế thừa Tkinter/MainWindow.

## Research

Kế thừa audit GUI gốc và kiến trúc queue/mainthread đã duyệt. Loại score0–100 và automatic device scan khỏi route hiện hành; giữ mã legacy để tương thích nguồn/tests.

## Changed Files và Architecture

gui/edition_pages.py, workers.py, main_window.py; config/settings.py; app.py dependency messaging; tools/smoke_edition.py.

Không xóa module/test gốc; các file mới thuộc các tầng có nhiệm vụ được nêu trong Source Code Map.

## Execution Flow

8pages thật: Dashboard/WiFi/Assessment/Import/Local Devices/History/Reports/Settings. Long job chạy Worker → queue → mainthread after; busy/progress/error/cancel và job_owner chống đổi snapshot khi chạy. Import/manual/AI có preview/confirm.

## Testing Results

136/136 tổng tests đạt khi nối GUI ban đầu; hidden-root smoke8pages, syntheticselection→worker rules→SQLite→history→PDF/CSV/JSON. Subprocess bị chặn trong offline smoke. Connected scope read thật thành công, không phát discovery packets.

## Manual Testing Guide

python app.py; theo docs15. ChọnBSSID/Quick/Advanced missing admin/manual conflict/AI preview/history/export. Kiểm tra resize/busy/error trên laptop trước buổi bảo vệ.

## Known Issues và Blockers

Hidden smoke chưa là useracceptance mọi DPI/resize. Npcap/TShark/Nmap chưa có; không LAN probe hoặc tự cài. API đã gửi không hủy phí; cancel Native hợp tác.

## Next Phase

Phase9: kiểm thử bổ sung, báo cáo xuất, đánh giá và tài liệu cuối.
