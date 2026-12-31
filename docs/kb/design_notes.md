# Ghi chú thiết kế cho kho RAG

Năm mục trích nguyên văn từ bản đặc tả của nhóm, dùng làm nguồn cho RAG (`config/rag_sources.yaml`).

### 4.10. AI Hallucination & Evidence Grounding
Hallucination = AI "bịa" thông tin. **Đối sách:** mọi nhận định phải trỏ tới **bằng chứng có thật** (field trong alert/log); không có bằng chứng → không kết luận. Đây là tiêu chí đánh giá bắt buộc (mục 14).

---

### 8.3. RAG giúp gì / không giúp gì

- **Giúp:** bổ sung kiến thức kỹ thuật/ SOP nhất quán, có trích dẫn; giảm phụ thuộc trí nhớ analyst.
- **Không giải quyết:** RAG **không** tạo bằng chứng; nếu kho tri thức sai/thiếu, retrieval cũng sai; không thay thế PCAP/log thực tế. Nhận định cuối vẫn phải bám bằng chứng SO.

### 10.1b. Điểm thực thi phản ứng — **giải quyết mâu thuẫn "chưa có firewall inline"**

> **Vấn đề đã tiếp thu:** Topology hiện tại **không có firewall inline** (VMnet10 là host-only, no gateway; traffic VM↔VM không đi qua thiết bị chặn nào). Nhưng thiết kế lại có chức năng "block IP". Phải chọn điểm thực thi **khả thi với topology thật**, không giả vờ có inline firewall.

**So sánh phương án:**

| Phương án | Cơ chế | Khả thi với topology hiện tại | Đánh đổi |
|---|---|---|---|
| **A. Endpoint-level containment: host-firewall trên victim (CHỌN cho MVP)** | Executor (VM5) kết nối victim **qua VMnet1 mgmt** và thêm rule chặn inbound từ IP attacker (iptables trên Linux / `netsh advfirewall` trên Windows) | **Có ngay** — victim VIC có NIC mgmt 10.10.1.20, không đổi topology | Chỉ ngăn **tại endpoint** (host-level), **không** phải chặn tầng mạng; chỉ áp được cho host có mgmt + executor truy cập được |
| **B. Network firewall inline (OPNsense/pfSense VM)** | Thêm **VM OPNsense/pfSense** làm gateway của một sub-segment; traffic đi xuyên qua → chặn tập trung ở tầng mạng, chặn được mọi host sau firewall | Cần **đổi topology**: VMnet10 không còn no-gateway thuần, phải chia subnet và định tuyến qua firewall VM | Sát thực tế SOC hơn, nhưng phức tạp, phải re-route, thêm VM, phá mô hình "lab cô lập no-gateway" hiện tại |
| **C. Mô phỏng (fallback)** | Đánh dấu "đã cách ly" cho mục tiêu không thể thực thi thật | Luôn được | Không phải phản ứng thật; nêu rõ |

**So sánh & quyết định (MVP = A):** chọn **A — endpoint-level containment bằng host-firewall trên VIC**, vì: (i) **không đổi topology** hiện có (VMnet10 giữ no-gateway, cô lập); (ii) triển khai nhanh, đủ để **demo trọn vòng** approve→thực thi→verify→rollback; (iii) đúng khả năng lab (VIC có mgmt). Phương án **B (OPNsense/pfSense inline)** mạnh hơn và giống SOC thật hơn, nhưng đòi **tái cấu trúc mạng** (biến VMnet10 thành mạng có gateway qua firewall VM) — để ở **hướng phát triển**, không làm trong MVP.

> **Gọi đúng tên (tiếp thu):** phương án A là **endpoint-level containment** (ngăn chặn ở host đích), **không** phải "network firewall blocking". Trong báo cáo và thông báo Telegram phải dùng đúng từ, tránh gây hiểu nhầm rằng traffic bị chặn ở tầng mạng.

> **Giới hạn quan trọng phải nêu:** **MS2 (10.10.10.30) không có NIC quản trị và không cài agent** → Executor **không** tiếp cận được để áp host-firewall. Do đó **các use case có demo phản ứng (UC02, UC05) phải hướng vào victim là VIC** (có mgmt, host được dịch vụ FTP/HTTP), không dùng MS2 làm điểm thực thi. Với kịch bản nạn nhân là MS2, phản ứng chỉ ở mức **đề xuất/mô phỏng** (C) hoặc cần phương án B. Đây là ràng buộc thật của lab, không che giấu.

> **Đồng bộ topology:** thêm **VM5 (AI/SOAR node, 10.10.1.30 trên VMnet1)**; Executor dùng VMnet1 để tới VIC. **Không** cấp cho VM5 đường vào VMnet10. Xem mục 5.8.

### 10.3b. Rollback & Audit bền vững — **xử lý tường minh các tình huống hỏng**

> **Vấn đề đã tiếp thu:** nếu lịch gỡ chỉ nằm trong bộ nhớ/timer tiến trình, khi VM5/Executor restart thì **mất lịch** → rule kẹt vĩnh viễn hoặc mất dấu.

**Action State Store (bền — SQLite/file trên VM5, ghi `fsync`, có transaction):**
```
action_id | target_host_id | management_ip | lab_ip | block_src_ip | enforce_interface | rule_ref(tag) | state | applied_at | expires_at | approver | evidence_bundle_id | last_error
state ∈ {pending, approved, executing, active, expired, rolled_back, failed, needs_review}
```

Quy tắc ghi: **ghi `state=executing` TRƯỚC khi áp rule**, rồi mới `active` sau khi áp + verify (write-ahead). **Reconciler** chạy định kỳ **và mỗi lần khởi động**.

**Xử lý tường minh sáu tình huống (tiếp thu):**

| Tình huống | Phát hiện | Xử lý |
|---|---|---|
| **VM5 restart** | Khởi động → Reconciler đọc store | Nạp lại mọi `active`, tính lại lịch theo `expires_at`; quá hạn → rollback ngay |
| **Executor restart** | Như trên (state trên đĩa) | Tiếp tục từ state bền; không mất lịch |
| **Áp rule thành công nhưng mất kết nối trước khi ghi nhận** | Khởi động thấy `state=executing` (chưa `active`) | Reconciler **kiểm tra thực tế** trên victim theo `rule_ref`: nếu rule **đã tồn tại** → hoàn tất thành `active`; nếu **không** → `failed`, báo analyst (tránh cả kẹt lẫn trùng) |
| **Rollback thất bại** | Lệnh gỡ trả lỗi | Retry có backoff; quá số lần → `needs_review`, cảnh báo analyst, **không** xóa khỏi store |
| **Rule bị thay đổi thủ công** | Verify theo `rule_ref` không khớp mong đợi | Không tự ý sửa; chuyển `needs_review`, báo analyst (có thể người đã can thiệp) |
| **Action gửi lại nhiều lần** | `action_id`/nonce đã xử lý | Idempotent (mục 9.3): không áp lại; trả trạng thái hiện tại |

- **Chỉ gỡ rule do hệ thống tạo** (khớp `rule_ref`/tag `SOAR-<action_id>`); rule mồ côi mang tag SOAR nhưng không có action → cảnh báo; rule không mang tag → **không đụng**.

**Audit: phân biệt append-only vs tamper-evident (tiếp thu):**
- **Append-only** = chỉ thêm, không sửa/xóa dòng. Cần, nhưng **chưa** chống được kẻ có quyền sửa file sau đó.
- **Tamper-evident** = **phát hiện được chỉnh sửa**: mỗi bản ghi audit móc xích bằng hash (`hash_n = H(hash_{n-1} || record_n)`) tạo **hash chain**; sửa một dòng cũ làm gãy chuỗi → lộ. Có thể ký định kỳ "checkpoint hash" bằng HMAC/khóa riêng để mạnh hơn.
- **Quyết định:** Audit Log dùng **append-only + hash chain (tamper-evident)**; nêu rõ đây là tamper-**evident** (phát hiện), không phải tamper-**proof** (chống tuyệt đối).

### 15.2. Giới hạn cốt lõi (nêu thẳng)
- AI **hỗ trợ**, không thay analyst; mọi phản ứng vẫn cần người duyệt.
- RAG không tạo bằng chứng; phụ thuộc chất lượng kho tri thức.
- Lab nhỏ, thiếu dữ liệu nhãn → ML hạn chế; kết quả chưa đại diện production.
- Phản ứng chỉ ở mức **endpoint containment trên host có mgmt** (VIC) + cách ly mô phỏng, không phải chặn tầng mạng hay hệ thống thật.
- Nội dung mã hóa (kế thừa giới hạn Đồ án 1) vẫn hạn chế cả tầng AI.

