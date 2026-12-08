# Phase 4 — Import và Data Normalization

## Objective và Results

Chuẩn hóa bằng chứng có nguồn gốc, giữ Unknown/conflict, hỗ trợ import có preview.

## Research

Kế thừa mapping và schema Phase2. Windows ưu tiên Native; TShark chỉ metadata từ management frames, không giả capture Ethernet có RSN.

## Changed Files và Architecture

normalization/evidence.py; importers/metadata.py; collectors/tshark_extractor.py; tests/test_evidence_import_v02.py và test_tshark_v02.py; tests/fixtures/metadata.synthetic.*.

Không xóa module/test gốc; các file mới thuộc các tầng có nhiệm vụ được nêu trong Source Code Map.

## Execution Flow

File≤10MB → format/schema/field/time validation → preview/map → confirm target BSSID/time → evidence append → snapshot mới. Unknown không thànhFalse; resolve giữ candidate/chosen IDs và reason, không xóa nguồn cũ. Manual reported không tự verified.

## Testing Results

11 tests normalization/import mới;38 tests collector/import đạt tại mốc Phase4. Sau đó thêm2 TShark contract tests bằng mock: thiếu tool, RSN metadata và Ethernet/no metadata. Không gọi TShark thật.

## Manual Testing Guide

Tạo Manual target BSSID00:11:22:33:44:55, import mẫu synthetic JSON/CSV, xác nhận time/target. Tạo giá trị khác nguồn và kiểm tra conflict/resolve. Quick không nhận manual/import; Advanced không bắt đủ admin.

## Known Issues và Blockers

TShark chưa cài; capture thật và legacy/vendor IE chưa kiểm chứng đầy đủ. File có secret fields bị từ chối, không import arbitrary router backup. Không upload PCAP.

## Next Phase

Phase5: rules trên normalized snapshot và expected outcomes từ catalog đã duyệt.
