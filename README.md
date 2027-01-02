# OnionGuard

Lớp AI + SOAR đặt cạnh Security Onion: đọc cảnh báo, gom bằng chứng, nhờ AI phân tích, hỏi người trực qua Telegram, được duyệt thì mới chặn.

Đồ án môn NT534 – An toàn mạng máy tính nâng cao.
Nhóm: Trang Tuấn Anh, Hà Thụy Ngọc Khuê, Chu Lê Đức Trung.

![Sơ đồ hệ thống](docs/img/so_do_he_thong.png)

## Cách hoạt động

1. **Đọc log** Suricata và Zeek từ Security Onion qua SFTP, 15 giây một lần.
2. **Gom bằng chứng** thành một gói, ký HMAC để phát hiện sửa đổi.
3. **RAG** tìm tài liệu liên quan trong kho của nhóm.
4. **AI phân tích** (`openai/gpt-oss-20b` qua Groq), trả về JSON.
5. **Kiểm tra câu trả lời của AI**: đúng khuôn, bằng chứng có thật, IP do code điền.
6. **Luật dự phòng** xét lại nếu AI không đề xuất chặn.
7. **Policy Engine** kiểm tra điều kiện, rồi gửi Telegram hỏi người trực.

Người trực bấm **Duyệt** thì policy kiểm lần nữa, VM5 mới SSH sang máy nạn nhân và thêm hai luật `iptables` chặn IP tấn công. Chặn có thời hạn và tự gỡ.

AI chỉ đề xuất, không chạy được lệnh nào. Không có người duyệt thì không chặn.

## Kết quả thử trong lab

| | Kịch bản | Phát hiện nhờ | Ai đề xuất chặn |
|---|---|---|---|
| UC1 | Dò mật khẩu FTP | Suricata + Zeek | Luật dự phòng |
| UC2 | Tải mã độc (file mẫu vô hại) | Mã băm trong Zeek `files.log` | AI |
| UC3 | Mã độc bám trong cron | Nhịp gọi đều trong Zeek | AI |
| UC4 | C2 beacon | Nhịp gọi đều trong Zeek | Luật dự phòng |
| UC5 | Lấy dữ liệu qua DNS | Tên miền dài bất thường | AI |
| UC6 | SYN flood | Kết nối S0 trong Zeek | AI |
| UC7 | Hỏi đáp và thử lừa AI | – | Không chặn |
| UC8 | Như UC2, khi Elasticsearch đã tắt | Như UC2 | AI |

Trong 7 kịch bản có chặn: chặn và gỡ đúng 7/7, AI gọi đúng loại tấn công 7/7, AI tự đề xuất chặn 5/7.

## Mã nguồn

| Thư mục | Nội dung |
|---|---|
| `soar/integration/` | Đọc log, luật phát hiện tự viết, gom bằng chứng |
| `soar/rag/` | Cắt tài liệu và tìm đoạn liên quan |
| `soar/ai/` | Prompt, gọi AI, kiểm tra câu trả lời, luật dự phòng |
| `soar/telegram/` | Gửi tin, nhận nút bấm, kiểm tra quyền |
| `soar/response/` | Policy Engine, chặn, tự gỡ |
| `config/` | Cấu hình, policy, nguồn tài liệu RAG |
| `scripts/soar_contain.sh` | Script chặn, cài trên máy nạn nhân |
| `scripts/demo/` | Kịch bản 8 use case |
| `tests/` | Test tự động |

## Chạy test

Cần Python 3.10 trở lên.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest pytest-asyncio
.venv/bin/python -m pytest -q
```

Cài lên lab: xem [scripts/deploy_vm5.md](scripts/deploy_vm5.md) và [scripts/setup_vic_soar_exec.md](scripts/setup_vic_soar_exec.md). Khóa API và token không nằm trong repo.

Chạy demo: xem [scripts/demo/README.md](scripts/demo/README.md). Chỉ chạy trong lab riêng, không chạy vào máy của người khác.

## Giới hạn

- Mới thử trên 7 kịch bản tự dựng, chưa đo tỉ lệ báo nhầm trên lưu lượng thật.
- Chỉ chặn theo IP, trên từng máy. Chưa chặn ở tường lửa mạng.
- Kho RAG còn nhỏ (33 đoạn). Tìm đúng tài liệu 67% trên 70 câu thử, chi tiết ở [docs/RAG_EVAL.md](docs/RAG_EVAL.md).
- Gói bằng chứng được gửi sang Groq. Mật khẩu và token được che theo mẫu, vẫn có thể sót.

Nhóm có dùng công cụ AI hỗ trợ viết và soát code.
