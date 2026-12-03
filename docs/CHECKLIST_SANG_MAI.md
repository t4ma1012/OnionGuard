# Checklist sáng mai (bạn tự làm; Claude chưa chạy bước nào dưới đây)

Claude **không đọc** `/var/lib/soar/readonly/secrets.env`, không nối OpenAI/Telegram thật, không chạy gì trên VM5.

## 0. Biết trước: có key rồi vẫn chưa chạy thật được

Còn thiếu 3 mảnh code (cần bạn đồng ý, xem `docs/CAU_HOI.md`):

| Thiếu | Hiện có |
|---|---|
| Chỗ chọn LLM theo cấu hình | `OpenAICompatClient` đã viết, nhưng `cli_readonly` luôn dùng FakeLLM |
| Client Telegram Bot API thật (gửi, sửa tin, nhận nút bấm) | chỉ có `FakeTelegram` |
| Chương trình chạy liên tục nối đọc log → triage → bot → policy → executor → reconciler (Phase 8) | các mảnh đã có và có test, chưa có `soar/app.py` |

## 1. Giá trị cần chuẩn bị

| Việc | Tên / nơi đặt | Giá trị |
|---|---|---|
| Key LLM | biến môi trường `OPENAI_API_KEY` (trong file bí mật) | bạn đã dán |
| Token bot | biến môi trường `TELEGRAM_BOT_TOKEN` (trong file bí mật) | bạn đã dán |
| Provider | `config/settings.yaml` → `llm_provider` | `openai_compat` (tên đề xuất, code chọn provider chưa viết) |
| Địa chỉ API | `llm_base_url` | `https://api.openai.com/v1` |
| Model | `llm_model` | **bạn chọn** theo danh sách model trong tài khoản; Claude không đoán tên. Client gửi `max_tokens` và `response_format=json_object`: chọn model nhận hai tham số này, hoặc báo để sửa client |
| Tên biến chứa key | `llm_api_key_env` | `OPENAI_API_KEY` |
| Người duyệt | `config/analysts.yaml` | Telegram user ID (số) của bạn, `role: senior_analyst` |

Nếu bạn chỉ thấy đoạn đầu key trong chat nào đó thì không sao; nếu từng gửi **đủ** key vào đâu, hãy thu hồi và tạo lại.

### Lấy Telegram user ID

Nhắn một tin bất kỳ cho bot của bạn, rồi trên máy có Internet (máy của bạn, không phải VM5):

```bash
read -rs T; curl -s "https://api.telegram.org/bot$T/getUpdates"; unset T
```

Tìm `"from":{"id":<số>` và `"chat":{"id":<số>,"type":"private"}`. Điền vào `config/analysts.yaml`:

```yaml
language: vi
analysts:
  - {user_id: <số from.id>, chat_id: <số chat.id>, role: senior_analyst}
```

Không đưa output của `getUpdates` hay URL có token vào chat/ảnh chụp.

## 2. Mở egress trên VM5 (bạn quyết, làm bằng quyền của bạn)

Chỉ cần TCP 443 tới:

- `api.openai.com`
- `api.telegram.org`

Xem cấu hình egress đang dùng (`/etc/soar/egress.conf` và rule firewall hiện có) rồi thêm đúng hai tên này; giữ
chặn mọi đích khác và `ip_forward=0`. Claude chưa kiểm tra định dạng file đó. Nên chụp snapshot VM5 trước.

Lưu ý: bật LLM thật nghĩa là tóm tắt log lab (đã qua bước che dữ liệu nhạy cảm) rời mạng lab; tin Telegram cũng vậy.

## 3. Chuyển file bí mật về /etc/soar (trên VM5, bạn tự chạy)

```bash
sudo install -o root -g soar -m 0640 /var/lib/soar/readonly/secrets.env /etc/soar/secrets.env
sudo ls -l /etc/soar/secrets.env            # phải là -rw-r----- root soar
sudo -u soar test -r /etc/soar/secrets.env && echo "soar doc duoc"
sudo shred -u /var/lib/soar/readonly/secrets.env
```

`root:soar 640`: tiến trình `soar` đọc được nhưng không sửa được. Snapshot VM đã chụp khi file còn ở chỗ cũ vẫn chứa key.

## 4. Cách `vm5_run.sh` sẽ nạp bí mật (mới viết ở đây, CHƯA thêm vào script, chưa chạy)

Thêm trước dòng `exec`:

```bash
SECRETS=/etc/soar/secrets.env
if [ -r "$SECRETS" ]; then
  # chỉ nhận đúng hai biến; KHÔNG dùng "source" để file này không thể chạy lệnh
  while IFS='=' read -r name value || [ -n "$name" ]; do
    case "$name" in
      OPENAI_API_KEY | TELEGRAM_BOT_TOKEN) export "$name=$value" ;;
    esac
  done <"$SECRETS"
fi
```

Cố ý **không** nạp `SOAR_EXECUTOR_LIVE` từ file: bật chế độ chặn thật phải là việc bạn gõ tay lúc chạy.

## 5. Đưa code mới lên VM5 (khi bạn muốn)

Khác bản đang cài: thêm `soar/rag`, `soar/telegram`, `soar/response`, `config/policies`, `config/analysts.yaml`,
`config/rag_sources.yaml`. RAG đọc tài liệu từ repo nên phải copy thêm `docs/spec` và `docs/DECISIONS.md`.
Không cần wheel mới. Lệnh (từ WSL), rồi cài bằng quyền của bạn theo `scripts/deploy_vm5.md`:

```bash
tar --exclude=__pycache__ -cf - soar config scripts docs/spec docs/DECISIONS.md requirements.lock \
  | ssh lab-vm5-ai-soar 'mkdir -p ~/soar-deploy && tar -xf - -C ~/soar-deploy'
```

## 6. Executor / VIC

1. Làm theo `scripts/setup_vic_soar_exec.md` (snapshot VIC trước), thử bằng IP giả `10.10.10.250`.
2. Để mặc định DRY-RUN. Chỉ đặt `SOAR_EXECUTOR_LIVE=1` sau khi đã có Phase 8 và đã thử dry-run trên lab.

## 7. Mặc định an toàn nếu bạn không làm gì

Không ai duyệt được (danh sách rỗng), executor dry-run, LLM giả, không tin nào gửi ra ngoài, không rule nào được áp.
