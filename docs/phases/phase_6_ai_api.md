# Phase 6 — AI API Integration

## Objective và Results

AI đa nhà cung cấp theo interface, OpenAI-compatible adapter và fallback rules khi lỗi.

## Research

Contract chat-completions được giới hạn rõ; không cho rằng mọi API dùng được khi thay Base URL. Tham số được khai báo theo capability của provider/model.

## Changed Files và Architecture

ai/provider.py, prompt.py, credentials.py; tests/test_ai_v02.py; Settings/preview tích hợp ở Phase8.

Không xóa module/test gốc; các file mới thuộc các tầng có nhiệm vụ được nêu trong Source Code Map.

## Execution Flow

Normalized evidence + rules → minimized payload/reference metadata → preview endpoint/model/hash → explicit confirm → bounded request → JSON/schema/IDs/status validation → explanation riêng. Không raw identifiers/notes/PCAP/password/key vào prompt.

## Testing Results

17 AI tests mới tại mốc đầu;42 AI+rules đạt. Sau đó bổ sung inventedID trong prose và category mâu thuẫn. Bao gồm timeout/auth/model/rate-limit/quota/server/invalidJSON/response/IDs; mocks được ghi nhãn. Không gọi provider thật.

## Manual Testing Guide

Settings nhập model/key/endpoint, chọn tham số được hỗ trợ, Save; Test Configured Model có xác nhận trước phí. Analyze with AI xem exact payload rồi confirm. API lỗi phải giữ rules.

## Known Issues và Blockers

Chưa có key/provider thật, chưa đo chất lượng/latency/cost. Credential Manager persistence chưa thử key thật; session path đãtest. Schema/IDs không chứng minh văn bản đúng ngữ nghĩa; advisory cần human review.

## Next Phase

Phase7: lưu snapshot, assessment và AI outcomes riêng, không ghi đè lịch sử.
