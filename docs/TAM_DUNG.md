# Tạm dừng 2026-12-21 (người dùng rời đi)

Commit mới nhất: `323fe4d` (cục bộ, không push). Việc quota/nhiễu đã commit đủ; không có thay đổi chưa commit của mình.
File chưa commit không phải của mình (giữ nguyên): `docs/NHAT_KY_AGENT.md` (hook), `scripts/demo/`.

Trạng thái lần kiểm cuối (trước khi dừng, không kiểm lại sau lệnh dừng): VM5 `soar-app` active, DRY-RUN, không drop-in, 0 pending; VIC 0 rule SOAR/UC05, `uc03tmp` đã xoá; Kali không còn listener/file test. Không có tiến trình thử nghiệm của mình đang chạy.

Việc còn lại (chưa làm):
1. Chờ Groq reset token/ngày (ước tính ≥ 2026-12-22 06:30Z, chỉ là ước tính từ log), kiểm bằng `scripts/check_groq_quota.py`.
2. Preflight theo `docs/QUAY_UC01_UC07_READY.md` §2, rồi mới quay theo §3. Hiệu quả chặn nhiễu trên traffic thật chưa đo.
3. Việc của người: nhãn/điểm/giá token (`data/eval/final-20261221`); nút Gỡ chặn / Đã xử lý LIVE chưa kiểm.
4. Thông báo "sẵn sàng quay" đã HUỶ theo lệnh dừng (callback `lt-recording-quota-09` đã gửi trước đó với `ready_to_record=false`).
