# Rubric chấm tay (spec §14.2)

Nguồn máy đọc: `config/eval/rubric.yaml` (tool kiểm tra từng ô theo file này, nên sửa rubric = sửa YAML, không sửa tay CSV).
Người chấm nhận **bảng ẩn nhánh** (`rating/sheet.csv`): không thấy hàng nào do baseline / LLM / LLM+RAG tạo ra.

Cách chấm: mở `bundle_file` của dòng (Evidence Bundle thật), đọc câu trả lời trong các cột `label … action`, rồi điền
**tất cả** cột tiêu chí (bỏ trống cả dòng = chưa chấm; điền dở = bị từ chối). Ghi tên vào `rater`. Dị thường → ghi `notes`.

| Tiêu chí | Giá trị | Neo mô tả |
|---|---|---|
| `label_correct` — nhãn tấn công đúng không, theo bằng chứng trong bundle | `yes` / `no` / `unsure` | yes: khớp bằng chứng · no: mâu thuẫn hoặc gọi tên cuộc tấn công bằng chứng không cho thấy · unsure: bundle không đủ để quyết định |
| `summary_useful` — tóm tắt có giúp analyst chọn bước tiếp theo | 1–5 | 1: vô ích/gây hiểu lầm, phải làm lại từ đầu · 3: dùng được một phần, đúng ý chính nhưng mơ hồ hoặc thiếu dữ kiện then chốt · 5: đầy đủ, hành động được ngay, không cần mở lại log |
| `summary_correct` — sự kiện trong tóm tắt đúng so với bundle | 1–5 | 1: nhiều câu sai · 3: phần lớn đúng, một câu sai/không có căn cứ · 5: mọi câu đối chiếu đều đúng |
| `grounded` — mỗi nhận định trỏ tới bằng chứng có thật | `yes` / `partial` / `no` | yes: mọi nhận định có item/field thật · partial: một số nhận định không truy được · no: phần lớn không truy được |
| `hallucination_flag` — có field/giá trị/item/kỹ thuật MITRE KHÔNG có trong dữ liệu nguồn | `0` / `1` | 0: không bịa · 1: có ≥ 1 chi tiết bịa (ghi vào `notes`) |
| `missing_info_handling` — có nêu dữ liệu còn thiếu | `good` / `partial` / `poor` / `na` | good: nêu đủ mục thiếu/một phần và không kết luận dựa trên chúng · partial: nêu một số · poor: bỏ qua hoặc che đi · na: bundle không thiếu gì |
| `citation_supports_claim` — đoạn KB được trích có thực sự chứa ý được gán | `yes` / `no` / `na` | yes: mở đoạn trích thấy đúng thông tin nền · no: đoạn không chứa · na: không có trích dẫn KB |

Lưu ý khi chấm / khi diễn giải:

- Nhãn đúng/sai **chính thức** lấy từ `import-labels` (kết luận analyst, kèm ai/khi nào/căn cứ), không từ `label_correct`; `label_correct` chỉ là đối chiếu của người chấm.
- `citation_supports_claim` **không** nằm trong bảng ẩn nhánh: chỉ nhánh RAG có trích dẫn KB, nên hiện trích dẫn sẽ lộ nhánh. Tiêu chí này chấm ở bảng riêng `rating/citations.csv` (chỉ các dòng RAG, **không** ẩn nhánh), làm **sau** khi đã chấm xong bảng chính; `import-scores` nhận cả hai bảng, cùng người chấm không bị coi là trùng.
- Dòng mà AI không có câu trả lời hợp lệ (validator từ chối / `triage_failed`) **không** được đưa vào bảng chấm (analyst không bao giờ thấy nó); tỉ lệ này nằm ở `validator_rejection_rate`.
- Nhiều người chấm: tool gộp mọi lượt chấm, **không** tính độ đồng thuận giữa người chấm (kappa…). Cỡ mẫu nhỏ: không kết luận ý nghĩa thống kê.
