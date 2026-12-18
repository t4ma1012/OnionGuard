# Báo cáo lab 2026-12-18 (đợt tiếp tục sau khi bật VM)

Không có khóa/mật khẩu trong file này. Mọi lệnh chỉ đọc trừ khi ghi khác.

**Mạng:** sau khi bạn đặt VMnet1 = 10.10.1.0/24 (host .1), `scripts/lab_preflight.sh` → 4/4 SSH OK (host key khớp `known_hosts`, BatchMode, không bỏ qua kiểm tra khóa).
Topology hiện tại: SO ens160 10.10.1.2 + NAT 192.168.17.130; VM5 nic-mgmt 10.10.1.30 + egress 192.168.17.131; VIC ens37 10.10.1.20, ens38 10.10.10.20, NAT .132; Kali eth1 10.10.1.10, eth2 10.10.10.10, NAT .129; gateway/DNS 192.168.17.2.
Kali → VIC `10.10.10.20`: ping 0% mất, cổng FTP 21 mở, có `hydra`, `hping3`. VIC chạy `vsftpd`; **chưa có** `soar_contain.sh` và user `soar-exec` (chưa cài đường thực thi), iptables VIC trống (ACCEPT).
Đã sửa trong repo: `protected_assets/networks` thêm dải 192.168.17.0/24 (54ce8d2). Wrapper VIC chỉ chặn 10.10.10.x trên NIC lab nên không bị ảnh hưởng.

**VM5 (đang chạy bản cũ, DRY-RUN):** `soar-app` active, enabled, NRestarts=0. Code mới (HEAD) và gói RAG (sha256 khớp) đã chép vào `~/soar-deploy/new`, `~/rag-bundle`. **Lỗi hiện tại:** DNS thất bại (resolver 192.168.17.2) → Telegram `getUpdates ConnectError` lặp lại trong journal; nguyên nhân khả dĩ nhất là firewall egress root còn dải 192.168.94.x (không đọc được file root để xác nhận).

**PCAP (xác minh thật):** `/nsm/suripcap/1/so-pcap.<epoch>` (18 file, o+r). `SuriPcapProvider` chạy từ VM5 bằng `soar-reader` qua SFTP: liệt kê 18 file, lọc luồng UDP 10.10.10.30→10.10.10.255:137 trong cửa sổ → `available`, 12 gói, 1464 byte (capture thật 2026-12-09). Mã mới chưa được cài vào `/opt/soar/app` (cần root).

**Chưa làm (cần root/người):** xem `blockers` trong báo cáo hoàn tất. Không có số liệu đánh giá/độ trễ/LIVE mới trong đợt này; mọi số chất lượng vẫn PENDING.
