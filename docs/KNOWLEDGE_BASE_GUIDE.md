# Knowledge Base và Retrieval

Kho kiến thức không dùng embedding, vector database hoặc dịch vụ inference. knowledge_base/index.json ánh xạ Knowledge ID, topic, tags, file và nguồn cho chín chủ đề trong knowledge_base/topics/.

retrieve_knowledge(evidence, enabled=True, limit=6) so tag không phân biệt hoa thường với Compact Evidence. Các mục có nhiều tag khớp hơn xếp trước. Khi cùng điểm thì sắp theo ID để kết quả ổn định. Đây là truy xuất tài liệu, không đánh giá rủi ro. enabled=False trả về danh sách rỗng.

Nguồn tham khảo lấy từ catalog đã có trong repository, gồm IEEE, Wi-Fi Alliance, RFC Editor, CERT/CC và NIST. Mỗi mục trả Knowledge ID và URL để provider trích dẫn. Phiên bản nguồn chỉ được ghi khi catalog xác định được. Nội dung ngắn trong KB hỗ trợ giải thích kỹ thuật, không thay thế tiêu chuẩn gốc.
