# Project Status — AI Edition V2

Upgrade Phase1–6 đã được triển khai trong workspace. Phiên bản ứng dụng2.1.0. Thiết kế đã duyệt giữ nguyên:12criteria/18rules,Quick9/Advanced18,LOW/MEDIUM/HIGH,maxseveritysaugrouping;hardening/observation không làm tăngrisk.

- Baseline thực tế trước nâng cấp: **172 passed**. Sau nâng cấp: **223passed /0failed /0skipped**. Kết quả cuối và toàn bộ file ảnh hưởng ở [UPGRADE_REPORT_V2](UPGRADE_REPORT_V2.md).
- API: ChatCompletions/Responses có adapters riêng, optionalSSE/structuredJSON, FetchModels/TOML/secureheaders. Automated tests làmock; **chưa liveXingchi hoặc provider nào bằng keythật**.
- UI:6pages, AnalyzeNetwork/Overview/TechnicalDetails, Manual/Import cùngAssessment, History/Reports gộp; retryAI giữassessmentID.
- Rules: đối chiếuAST xác nhận businessconditions không đổi khi refactor; không thêmpolicy/rule.
- HardwareV2: auditNative20/Netshraw20parsed20; sau refactorNative10BSSID completednotification/Netshraw10parsed10, khôngwarning. ScanNetsh1 cũ tồn tại nhưng không có raw cũ để kết luậnparserbug.
- UserDB:giữnguyênvịtrí/schema;hash/counts đượcđốichiếutrướcsau. Khôngxóa3scans/3assessments hiệncó.
- Verification:GUIrealTk/queue vớiDBriêng, syntheticHTTP/scenarios;PDFđãrender/xem. FullDPI/driver/locationdenied/Npcap/TShark/Nmap/livemodel/humanAIrubric còn cần thử.
- Khôngcàisystemtools, khôngsửamôitrườngCodex/venv, khônggọiAPIbằngkeythật,khôngLANprobe,khôngGitreset/push.

Chạy: `.venv-phase0/Scripts/python.exe app.py`. Hướng dẫn mới ở [docs/user](user/user_guide.md); SourceCodeMap ở [developer/source_code_map.md](developer/source_code_map.md). Báo cáoPhase0–9 giữởphases/; tài liệuthaythế vàGUIcũ ởarchive/.
