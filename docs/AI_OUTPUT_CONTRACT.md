# AI Output Contract 1.0.0

Schema chuẩn nằm ở contracts/ai_output.schema.json. Contract tách kết quả inference hoàn tất khỏi lỗi inference.

## Kết quả hoàn tất

Các trường bắt buộc gồm schema_version, assessment_id, analysis_status=completed, model, overall_risk, summary, findings, positive_findings, unknown_information và limitations. assessment_id phải bằng ID của Compact Evidence đầu vào.

Mức overall_risk và severity của finding chỉ nhận LOW, MEDIUM, HIGH hoặc INSUFFICIENT_EVIDENCE. Không có thang điểm 0 đến 100.

Mỗi finding cần id, category, severity, observation, reasoning, evidence_refs, knowledge_refs và recommendation. Positive finding cũng cần Evidence ID và Knowledge ID có thật. Validator kiểm tra tham chiếu trước khi giao kết quả cho GUI.

## Lỗi inference

Object lỗi có analysis_status=error, assessment_id trùng với Compact đầu vào kể cả khi lỗi, và error chứa code cùng message. Mã lỗi hợp lệ là MODEL_UNAVAILABLE, AI_NOT_CONFIGURED, TIMEOUT, INVALID_OUTPUT và CANCELLED. Object lỗi không có overall_risk hoặc findings hoàn tất.

Dùng processing.validate_ai_output.validate_ai_output(result, evidence, knowledge) để kiểm tra JSON Schema, assessment ID và mọi tham chiếu.
