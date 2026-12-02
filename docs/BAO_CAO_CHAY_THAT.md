# Báo cáo chạy thật trên VM5 với Security Onion — 2026-12-03

Giờ trong báo cáo là **UTC** theo đồng hồ VM5 (lúc chạy: 2026-12-02 18:01 → 19:07 UTC). Dừng trước Phase 4.

## Kết luận

- Chuỗi `đọc log SO → Evidence Bundle → triage (FakeLLM) → in kết quả` **chạy được với SO thật**.
- Mục tiêu "đúng 3 alert + 2 kết nối cổng 21" **không khớp thực tế**: SO có **12** alert sid 2002383 trong ngày 2026-12-01, chương trình thấy đủ 12. 3 alert bạn nêu nằm trong đó, mỗi cái nối với 1 kết nối riêng (3 kết nối, không phải 2).
- Cả 12 alert: kẻ tấn công `10.10.10.10`, nạn nhân `10.10.10.20`. Audit log hợp lệ. Không mất, không trùng, kể cả sau mốc Zeek xoay giờ 19:00.

## 1. Đã chạy gì

| Bước | Kết quả |
|---|---|
| Khảo sát SO (`scripts/so_survey.sh`, chỉ `ls`/`zcat`/`grep` qua key `soar_reader`) | 3 alert ở `/nsm/suricata/eve-2026-12-01-18:20.json` (chưa nén); dòng conn.log của chúng ở `/nsm/zeek/logs/2026-12-01/conn.18:00:00-19:00:00.log.gz` (đã nén) |
| Thêm chế độ đọc bù file `.gz` (`--backfill-since`) + test | Local trên Python 3.10.12: 157 test pass, ruff sạch, `mypy --strict soar` sạch |
| Cài vào `/opt/soar/app` bằng wheel offline | checksum OK, `pip check` OK |
| Lần 1: `--once --backfill-since 2026-12-01` | exit 0, stderr rỗng, 12 alert, đọc 299 dòng, 0 dòng lỗi (DLQ) |
| Vòng lặp `--interval 30`, 18:01:49 → 19:07 (qua mốc xoay giờ) | 0 alert mới, stderr rỗng; đã dừng bằng `kill -TERM` |
| Lần 2: `--once --backfill-since 2026-12-01` | exit 0, 0 alert mới, đọc lại 41 file / 329 dòng, 0 file lỗi |

Known_hosts: `/opt/soar/.ssh/known_hosts` **đã có sẵn** host 10.10.1.2 nên **không** chạy `ssh-keyscan`. Vân tay đang dùng (chưa đối chiếu với console của SO):

- ED25519 `SHA256:e9Nz9JXLe3irwFGf3+ljeZtPMD8IeqMMOeYqQlvIPt4`
- RSA `SHA256:3cITDqy/rr1MW3nLh2WiC+PBs+zp3eIIJ5m1lPB9I/E`
- ECDSA `SHA256:KH2EeN9Z663W/v08prQMygnmlKsDEo4AUVlteCvGX0k`

## 2. Kết quả: 12 alert sid 2002383 (2026-12-01)

Mỗi dòng: `status ok`, hướng lấy từ `zeek_conn_orig_h`, nhãn `brute-force-ftp`, đề xuất `propose_contain_ip` chặn `10.10.10.10`, `executed=false`, không cảnh báo/lỗi.

| Giờ UTC | Cổng nguồn → :21 | Zeek uid | Ghi chú |
|---|---|---|---|
| 18:20:43 | 48838 | Cestt42yHeX2BTShFf | |
| 18:20:50 | 58738 | C6jAkD4gI6UbQw3MQ4 | |
| 18:21:00 | 48482 | CzwpTvzO79nZ66pi2 | |
| 18:21:08 | 45032 | CqANEq45rfoiy4CD8 | |
| 18:21:17 | 47788 | CBoy8p3wC6jMEhgno5 | |
| 18:21:24 | 47774 | CBWBDAQvVdpULNCE7 | |
| 18:24:43 | 56632 | CReDEs1XYuQNPFL565 | |
| 18:24:49 | 35426 | CAaHd62uEe0LbcMOD | |
| 18:24:59 | 51000 | CpgPa4106VN75II7Y7 | |
| 18:25:05 | 48500 | Crc08C4hgmIjUl4eNe | mục tiêu `1:Q/jAEusbDQvwaGc0qCbOZM6g8is=` |
| 18:25:15 | 55510 | CSft1T18xxNxYvGvR7 | mục tiêu `1:Aw69P2hG9cGLpkDCEj8kHrIQ6Tk=` |
| 18:25:21 | 55524 | CEINl11SjQ1SCyTNze | mục tiêu `1:lIQt2FA+E/aog57WbqV1+MzSw0k=` |

SO có 21 kết nối `10.10.10.10 → :21` từ 2026-12-01: 2 đợt, mỗi đợt 10 kết nối (18:20:33–18:21:14 và 18:24:34–18:25:12), cộng 1 kết nối lẻ lúc 16:45:22.

## 3. Đối chiếu mất/trùng (`scripts/vm5_verify.py`, đọc file trên SO độc lập với code SOAR)

| | Trước vòng lặp (18:03) | Sau mốc 19:00 (19:07) | Sau lần 2 |
|---|---|---|---|
| Alert SO / DB | 12 / 12 | 12 / 12 | 12 / 12 |
| Alert mất / thừa / trùng | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| uid conn.log SO / dòng DB | 112 / 112 | 123 / 123 | 123 / 123 |
| uid mất / trùng | 0 / 0 | 0 / 0 | 0 / 0 |
| Audit chain | hợp lệ | hợp lệ | hợp lệ |
| DLQ | 0 | 0 | 0 |

Xoay giờ 19:00: audit có `zeek_rotation_recovered` cho conn, dns, notice, đều `lines_recovered: 0` và `old_offset = archive_size`, tức đã đọc hết file trước khi Zeek nén. File nén 18:00–19:00 có 12 dòng conn, thiếu 0; file `current` mới thiếu 0.

## 4. Lỗi đã tìm thấy và đã sửa (commit `c120fcb`)

- **Mất alert (lỗi có sẵn):** nếu đọc EVE xong (đã ghi checkpoint) mà đọc Zeek bị lỗi SFTP, `poll()` trả danh sách rỗng, alert không bao giờ được đọc lại. Giờ vẫn trả các alert đã ghi nhận. Có test.
- Chương trình không đọc file đã nén trong lần chạy đầu: thêm `--backfill-since YYYY-MM-DD` (chỉ đọc, tối đa 90 ngày, không tạo alert trùng).
- 23 lỗi mypy (chỉ sửa khai báo kiểu); `make lint` giờ chạy cả `soar/`.

## 5. Phát hiện: heuristic Zeek (UC02) không báo gì với tấn công thật

Chỉ có alert Suricata; heuristic không sinh alert nào. Tính lại trên số liệu thật:

- SO **không có `ftp.log`** (ngày 12-01 và `current`), nên luật "10 lần mã 530" không có dữ liệu.
- Luật dự phòng "10 kết nối FTP ngắn / 60 s" chỉ đếm kết nối dài ≤ 10 s, mà kết nối thật dài khoảng 8,7–10,7 s: đợt 1 chỉ 3/10, đợt 2 chỉ 6/10 được tính.
- Cửa sổ 60 s cố định theo phút còn chia mỗi đợt làm đôi (3 → 1+2; 6 → 2+4).

Chưa sửa ngưỡng vì đây là quyết định của bạn (câu 2 trong `docs/CAU_HOI.md`).

## 6. Lỗi/trở ngại trong lúc làm

- Lệnh khởi động vòng lặp trả exit 124 do `timeout` bên ngoài của tôi ngắn hơn `sleep`; vòng lặp vẫn chạy bình thường.
- Gửi diff cho Codex review (khác hãng) **bị từ chối quyền**; không đi vòng. Code `c120fcb` **chưa có review độc lập**.
- Không bước nào lỗi 2 lần liên tiếp.

## 7. Chưa kiểm tra / giới hạn

- Không có alert Suricata mới trong lúc xoay giờ (không có tấn công, và tôi không được SSH Kali) → **chưa thử trường hợp alert đến đúng lúc xoay**.
- Đường khôi phục có `lines_recovered > 0` chưa xảy ra trên SO thật (chỉ có test giả lập).
- `vm5_verify.py` chỉ đối chiếu alert Suricata và conn.log; dns/notice chưa đối chiếu độc lập.
- Nếu chương trình bị tắt đúng giữa lúc adapter ghi checkpoint và service lưu `pending_alerts`, có thể mất alert. Bundle đã tạo nhưng chưa kịp in thì không in lại.
- File EVE bị nén trong lúc chương trình tắt chỉ được đọc khi chạy `--backfill-since` (tối đa 90 ngày).
- Có cấu hình retention nhưng chưa có chỗ nào gọi dọn dữ liệu cũ: database sẽ lớn dần.
- Triage dùng FakeLLM: kết quả nhãn/đề xuất **không** đánh giá được chất lượng LLM thật.

## 8. Đã đụng vào đâu

- Chỉ SSH vào `lab-vm5-ai-soar`. Từ VM5 chỉ đọc SO bằng key `soar_reader`. Không dùng `soar_exec`.
- Ghi trên VM5: `/opt/soar/app`, `/var/lib/soar/readonly` (gồm khóa HMAC mới tạo để ký bundle, 0600), `~t4ma/soar-deploy`.
- Không sudo root, không sửa firewall/netplan/sysctl/sshd/`/etc`, không mở Internet, không token, không chặn IP, không chạy hành động SOAR.
- Không commit key hay log của SO. Code ở nhánh `vm5-readonly-run`, **chưa push**.

## 9. Bạn cần quyết

Xem `docs/CAU_HOI.md` câu 2 và 10–14:

1. 12 alert (thay vì 3) có đúng với số lần bạn tấn công không?
2. Chỉnh heuristic UC02 thế nào?
3. Cho phép gửi diff cho Codex review?
4. Gộp `vm5-readonly-run` vào `master`?
5. Đối chiếu vân tay SSH trên console SO.
6. Xóa `~t4ma/soar-deploy` trên VM5 (có `survey.txt` chứa dòng log SO và khóa giả của smoke test)?
