# Chạy thật trên VM5 — 2026-12-03

**Trạng thái (đợt 2 cùng ngày): Gemini, Telegram và review Codex đã xong. Còn lại: bạn chạy các lệnh root để cài dịch vụ.**
Dịch vụ `soar-app` **chưa** được cài hay chạy. Không rule nào được áp ở đâu cả.
Phần từ đầu đến hết "Bước 3" là đợt 1 (dừng vì Gemini 503 hai lần).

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

## Đợt 2

### Gemini (tối đa 3 model, 2 phút, cảnh báo giả)
```
gemini-3.8-flash      503, thử lại sau 2s, 5s, 15s, vẫn 503:
   "This model is currently experiencing high demand. Spikes in demand are usually temporary. Please try again later." (UNAVAILABLE)
gemini-3.5-flash-lite ok, 1 lần gọi, in=2526 out=672, 2852 ms, nhãn=brute-force-ftp đề xuất=none
```
`gemini-2.5-flash` không cần thử. Nguyên nhân 503: máy chủ Google quá tải model đó. Bạn chốt `gemini-3.5-flash-lite`.
Chạy lại bằng cấu hình đã cài (không `--model`): ok, in=2511 out=836, 3124 ms; validator hạ một mục MITRE thiếu căn cứ
(`mitre_downgraded`).

### 429 và 503 trong code
- 503: thử lại tối đa 3 lần (2s, 5s, 15s), log `llm_overloaded`, lỗi `LLMOverloaded`.
- 429: chỉ thử lại đúng 1 lần khi máy chủ cho `Retry-After` ≤ 30s, còn lại bỏ ngay; log `llm_rate_limited`, lỗi `LLMRateLimited`.
- Nội dung lỗi được in sau khi che key, bỏ ký tự điều khiển, cắt 300 ký tự.

### Telegram
`analysts.yaml` chỉ ghi trên VM5 (repo vẫn để rỗng). `smoke_live --telegram`: `đã gửi tới người duyệt #1` →
`đã nhận nút bấm từ người duyệt: gửi, nhận và sửa tin đều chạy`, exit 0.

### Review Codex
`gpt-6.2-astra`, chỉ đọc, sau khi quét bí mật. 12 phát hiện: sửa 8, sửa một phần 1, bác 2, chờ bạn 1.
Chi tiết: `docs/critiques/review-buoc1-6-codex.md`.

### Bản cuối trên VM5
| Kiểm tra | Kết quả |
|---|---|
| Test trên Python 3.10.12 | **361 passed** (46.33 s) |
| `systemd-analyze verify` (user `soar`) | exit 0; chỉ cảnh báo quyền thực thi của file nguồn (lệnh `install -m 644` khắc phục) và một unit netplan không liên quan |
| `/opt/soar/test` | đã xóa |
| `soar-app` | `inactive` (chưa cài) |

### Việc của bạn
Chạy khối lệnh root trong `docs/CHECKLIST_SANG_MAI.md` mục "1–4", rồi dán log.

### Chưa kiểm
Unit chạy thật; luồng log SO thật → Gemini → Telegram; chặn thật trên VIC; các bản sửa sau review chưa được review lại;
không có review Gemini.
