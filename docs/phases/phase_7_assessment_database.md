# Phase 7 — Assessment và Database

## Objective và Results

Nối workflow và lưu SQLite bất biến, bảo toàn dữ liệu cũ.

## Research

Thiết kế thu gọn từ Phase2: snapshot JSON tự chứa thay nhiều bảng evidence/targets; giữ migration/version/transaction/backup và FK cho AI records.

## Changed Files và Architecture

application/service.py; database/edition_repository.py; tests/test_edition_repository.py; docs07 database ERD.

Không xóa module/test gốc; các file mới thuộc các tầng có nhiệm vụ được nêu trong Source Code Map.

## Execution Flow

Scan → save scan; snapshot → offline assessment → immutable save; AI consent → outcome hoặc failure metadata. Mỗi operation connection riêng, parameterized SQL/FK/transaction. Backup sqlite trước migration, không drop/rename7bảng gốc.

## Testing Results

3 integration/repository tests tại mốc Phase7, cumulative83 tests mới đạt; sau đó thêm invalid evidence reference test. Kiểm tra giữ user_data, migration idempotence/backup, immutable history, cascade, offline no-key workflow.

## Manual Testing Guide

python -m pytest -q tests/test_edition_repository.py. Mở History, view/compare cùngBSSID, delete có confirm; thay working evidence không đổi assessment cũ.

## Known Issues và Blockers

Kiểm thử dùng DB riêng; chưa migrate DB gốc của người dùng. App sẽ backup/migrate khi khởi động. JSON không là chữ ký chống sửa độc hại; không giả FK cho phần tử JSON.

## Next Phase

Phase8: nối Tkinter với service/repository và worker queue.
