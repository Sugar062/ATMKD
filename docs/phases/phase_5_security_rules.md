# Phase 5 — Security Rules Engine

## Objective và Results

Triển khai12criteria/18rules đã duyệt, Quick9/Advanced18 và max severity sau grouping.

## Research

Dùng nguồn đã nghiên cứu trong catalog, giữ ReferenceID. Severity và minimum12 là project policy, không nhãn chuẩn. Sửa tránh suy diễn: RSN/802.1X từ beacon dùng RSN-Enterprise, không tự chứng minh WPA3 Enterprise.

## Changed Files và Architecture

security/catalog.py, security/assessment.py; tests/test_rules_v02.py và test_additional_cases_v02.py; cập nhật requirements.txt thêm jsonschema và docs04/05/06.

Không xóa module/test gốc; các file mới thuộc các tầng có nhiệm vụ được nêu trong Source Code Map.

## Execution Flow

Validated snapshot → EvidenceView từng rule → status/evidence refs → requirement FAIL theo issue_group → max LOW/MEDIUM/HIGH → counts/completeness/limitations riêng. Hardening/observation không có severity. No Risk Findings Detected khác Insufficient Evidence, cả hai có risknull.

## Testing Results

25 tests rules mới; cumulative63 collector/import/rules đạt tại mốc Phase5. Sau đó bổ sung nhánh admin/firmware/isolation/WAN/Enterprise/unknown/conflict. Oracle lấy từ catalog, không tự lấy engine output làm đáp án.

## Manual Testing Guide

python -m pytest -q tests/test_rules_v02.py tests/test_additional_cases_v02.py. GUI chọn từng rule để xem evidence/source và lý do PASS/FAIL/UNKNOWN/N/A/NOT_ASSESSED.

## Known Issues và Blockers

Unsupported OWE PMF/new profiles/Compatibility/override/192bit giữ UNKNOWN. PASS chỉ cho điều kiện hẹp; không chứng nhận an toàn, không score0–100.

## Next Phase

Phase6: provider tùy chọn chỉ giải thích kết quả deterministic.
