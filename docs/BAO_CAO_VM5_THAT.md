# Chạy thật trên VM5 — 2026-12-03

**Trạng thái: DỪNG ở bước 3.** Gọi Gemini lỗi HTTP 503 hai lần (quy tắc: một bước lỗi 2 lần thì dừng và báo).
Dịch vụ `soar-app` **chưa** được cài hay chạy. Không rule nào được áp ở đâu cả.

## Quyền và giới hạn đã giữ
- Chỉ SSH `lab-vm5-ai-soar` (user `t4ma`, dùng `sudo -n -u soar`); không dùng sudo root, không SSH máy khác.
- `/etc/soar/secrets.env`: không đọc, in, grep, source hay copy. Chỉ truyền đường dẫn cho `soar.smoke_live --env-file`,
  chương trình tự lấy đúng `GEMINI_API_KEY`, `TELEGRAM_BOT_TOKEN`, không in giá trị.
- Không sửa firewall.

## Trước đó: bạn tự chạy `morning_vm5.sh --apply-unit vm5-egress.service`
Kết quả bạn dán: `KẾT QUẢ: đạt.` Gemini và Telegram tới được; `1.1.1.1:443/80`, `8.8.8.8:443`, `example.com:443`,
`api.openai.com:443` bị chặn; `ip_forward` v4/v6 = 0. Bản cũ: `/etc/soar/egress.conf.bak-20261203-041043`.
`api.anthropic.com` vẫn được cho phép (không còn dùng).

## Bước 1: chép code, cài, test — ĐẠT
| Việc | Kết quả |
|---|---|
| Sao lưu bản cũ trên VM5 | `/opt/soar/app.bak-20261203-052731.tgz` |
| Cài code mới vào `/opt/soar/app` (`soar`, `config`, `scripts`, `docs/spec`, `docs/DECISIONS.md`, `requirements.lock`) | xong; venv chạy thật giữ nguyên |
| Toàn bộ test trên Python **3.10.12** của VM5 | **348 passed** (47.77 s) |

Test chạy trong `/opt/soar/test` (bản đầy đủ + gói pytest chép từ `.venv310` trên WSL, không tải mới).
Xóa khi không cần: `sudo -u soar rm -rf /opt/soar/test`.

Mới viết cho đợt này: `soar/smoke_live.py` (`--list-models`, `--llm` với cảnh báo giả, `--telegram`), 9 test.
Cục bộ: 348 test đạt, ruff và `mypy --strict soar` sạch.

## Bước 2: firewall + key — ĐẠT
`smoke_live --list-models` thoát 0, trả 67 model. Các model Flash ổn định có trong danh sách:
`gemini-2.5-flash`, `gemini-3.5-flash`, `gemini-3.6-flash`, `gemini-3.7-flash`, `gemini-3.8-flash`.

## Bước 3: gọi Gemini — LỖI 2 LẦN, DỪNG
Bạn giao Claude chọn model. Chọn `gemini-3.8-flash` (Flash số mới nhất không gắn "preview"; chưa tra giá/quota).

Lần 1:
```
LLM: openai_compat:gemini-3.8-flash
trạng thái: fallback (số lần gọi: 0)
  - llm_unavailable: OpenAI-compatible HTTP error: status=503
nhãn=unknown đề xuất=none
exit=1
```
Lần 2 (đổi sang `gemini-3.5-flash`): cùng lỗi `status=503`, exit 1.

- **Đã kiểm chứng:** cùng host và key thì `--list-models` chạy; khi chat lỗi, hệ thống chuyển sang phân tích theo luật.
- **Chưa biết nguyên nhân.** 503 thường là phía Google quá tải/tạm ngừng, nhưng công cụ chỉ in mã lỗi, chưa xem nội dung trả về.
  Chưa gọi chat thành công lần nào, nên chưa biết endpoint có nhận `response_format` và `max_tokens` không.
- Client chỉ thử lại khi 429 (đúng yêu cầu cũ), không thử lại 503.
- `llm_model` trong `config/settings.yaml` vẫn là `TODO(CONFIRM)`: chưa model nào gọi được.

## Chưa làm
| Việc | Ghi chú |
|---|---|
| `smoke_live --telegram` | cần ghi `analysts.yaml` trên VM5 (ID bạn đã gửi) và bạn bấm nút trong lúc chạy |
| Bước 4: cài `soar-app.service` | chưa |
| Bước 5: review Codex (câu 23) | chưa gửi gì |
| Thử đầu-cuối, chặn thật | chưa |

## Đề xuất (chờ bạn quyết, xem `CAU_HOI.md` câu 25)
1. Đợi 15–30 phút rồi thử lại `--llm`; kèm sửa nhỏ để công cụ in nội dung lỗi (đã che key) và client thử lại cả 503.
2. Trong lúc chờ, làm tiếp Telegram, cài dịch vụ DRY-RUN và review Codex (không phụ thuộc Gemini).
