# Báo cáo lab 2026-12-18 (đợt tiếp tục sau khi bật VM)

Không có khóa/mật khẩu trong file này. Mọi lệnh chỉ đọc trừ khi ghi khác.

**Mạng:** sau khi bạn đặt VMnet1 = 10.10.1.0/24 (host .1), `scripts/lab_preflight.sh` → 4/4 SSH OK (host key khớp `known_hosts`, BatchMode, không bỏ qua kiểm tra khóa).
Topology hiện tại: SO ens160 10.10.1.2 + NAT 192.168.17.130; VM5 nic-mgmt 10.10.1.30 + egress 192.168.17.131; VIC ens37 10.10.1.20, ens38 10.10.10.20, NAT .132; Kali eth1 10.10.1.10, eth2 10.10.10.10, NAT .129; gateway/DNS 192.168.17.2.
Kali → VIC `10.10.10.20`: ping 0% mất, cổng FTP 21 mở, có `hydra`, `hping3`. VIC chạy `vsftpd`; **chưa có** `soar_contain.sh` và user `soar-exec` (chưa cài đường thực thi), iptables VIC trống (ACCEPT).
Đã sửa trong repo: `protected_assets/networks` thêm dải 192.168.17.0/24 (54ce8d2). Wrapper VIC chỉ chặn 10.10.10.x trên NIC lab nên không bị ảnh hưởng.

**VM5 (đang chạy bản cũ, DRY-RUN):** `soar-app` active, enabled, NRestarts=0. Code mới (HEAD) và gói RAG (sha256 khớp) đã chép vào `~/soar-deploy/new`, `~/rag-bundle`. **Lỗi hiện tại:** DNS thất bại (resolver 192.168.17.2) → Telegram `getUpdates ConnectError` lặp lại trong journal; nguyên nhân khả dĩ nhất là firewall egress root còn dải 192.168.94.x (không đọc được file root để xác nhận).

**PCAP (xác minh thật):** `/nsm/suripcap/1/so-pcap.<epoch>` (18 file, o+r). `SuriPcapProvider` chạy từ VM5 bằng `soar-reader` qua SFTP: liệt kê 18 file, lọc luồng UDP 10.10.10.30→10.10.10.255:137 trong cửa sổ → `available`, 12 gói, 1464 byte (capture thật 2026-12-09). Mã mới chưa được cài vào `/opt/soar/app` (cần root).

**Chưa làm (cần root/người):** xem `blockers` trong báo cáo hoàn tất. Không có số liệu đánh giá/độ trễ/LIVE mới trong đợt này; mọi số chất lượng vẫn PENDING.

## Cập nhật 18:10 — chẩn đoán đúng nguyên nhân + triển khai (đã có quyền sudo trên VM5/VIC)

**Hai lỗi "thường" người dùng gặp:**
1. `user_fix_egress_nat.sh` dừng vì không có `192.168.94.` trong 2 file: đúng — `egress.conf` chỉ liệt kê tên host, `vm5-egress.sh` (nftables) cho UDP 53 ra `nic-egress` tới mọi đích. **Giả định "firewall còn dải cũ" sai** (script đó bỏ, không dùng).
   Nguyên nhân thật (có bằng chứng): từ **mọi VM** (VIC không firewall, Kali, SO) UDP/53 tới `192.168.17.2` timeout, ARP của `192.168.17.2` `INCOMPLETE/FAILED`, ping 1.1.1.1 "No route to host"; trong khi host có Internet (`Resolve-DnsName api.telegram.org` ok) và `VMware NAT Service`/`VMnetDHCP` báo Running. → thiết bị NAT của `VMnet8` không trả lời sau khi VMware đổi subnet (DHCP vẫn cấp địa chỉ). Cách sửa: restart `VMware NAT Service` (cần admin Windows).
2. `user_run_vm5.sh` dừng vì `/opt/soar/app` ≠ `~/soar-deploy/new`: runbook thiếu bước đồng bộ (`install_soar_app.md` §2). Đã thêm `scripts/user_sync_vm5.sh` (sao lưu `~/bak-*/`, rsync `--chown=root:soar`, giữ `analysts.yaml` và `.venv`, kiểm `diff`). Chạy xong: root:soar 750, `analysts.yaml` root:soar 640, `.venv` root:soar.
3. `user_install_rag_vm5.sh`: cài xong thật (không treo; pip cài torch ~10 phút); drop-in `rag.conf` bị `user_run_vm5.sh` từ chối (đúng chủ ý) → đường dẫn RAG chuyển vào `scripts/soar-app.service`, drop-in đã xoá.

**Đã triển khai & xác minh trên VM5 (lab thật):** bản HEAD, `soar-app` active, DRY-RUN, audit hợp lệ, `NRestarts` 0.
RAG ngữ nghĩa: `rag_backend = sentence-transformers (paraphrase-multilingual-MiniLM-L12-v2@e8f8c211…), search=faiss, fallback_reason=null, index_status=built` (chỉ mục ở `/var/lib/soar/rag_index`), nạp ≈ 48 s, RSS dịch vụ ≈ 1,24 GB / RAM 7,9 GB.
PCAP: provider mới có trong bản triển khai (xem mục PCAP ở trên; bundle alert thật kèm PCAP vẫn chờ một đợt tấn công).

**VIC executor (lab thật):** `user_run_vic.sh` đạt toàn bộ (user `soar-exec`, wrapper root:root 755 `LAB_IFACE=ens38`, sudoers chỉ cho wrapper, key khóa `from=10.10.1.30,command=,restrict,no-pty`, thử IP giả 10.10.10.250: add/check/remove, từ chối chặn VM5/VIC/không hạn/>120 phút, **tự gỡ rule sau ~180 s khi "VM5 chết"**).
Vân tay host key VIC `SHA256:Ly3KMzqz…` khớp giữa console VIC và `ssh-keyscan` từ VM5 trước khi thêm vào `/etc/soar/known_hosts`.
Từ VM5 bằng `SshVictimShell` thật (user `soar`, `StrictHostKeyChecking` qua known_hosts): `list`→rỗng; `add` IP giả→rc0; `check`→rc0; `list` thấy thẻ `SOAR-ACT-…` (đường phát hiện rule mồ côi); `remove`→rc0; `check`→rc3; `add` VIC/SO mgmt→rc2 (từ chối). Key `soar_exec` chạy `id` → "lenh khong duoc phep" rc2. VIC iptables sạch sau test.
Snapshot VIC bằng `vmrun` chạy rất lâu (không hoàn tất khi cài); rollback dùng `user_run_vic.sh --uninstall`.
