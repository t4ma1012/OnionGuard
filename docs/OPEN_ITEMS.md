# OPEN ITEMS — cần xác minh trên lab thật

Mỗi `TODO(CONFIRM)` trong code phải có một dòng ở đây.

| Mục | Nơi trong code | Cách xác minh |
|---|---|---|
| Tên interface lab của VIC (`ens34`?) | (Phase 6) | `ip a` trên VIC |
| community_id có bật trong Suricata/Zeek của SO không | soar/integration | xem 1 bản ghi eve/conn.log có trường `community_id` |
| Cách lấy PCAP programmatic trên bản SO free | soar/integration/pcap.py | thử `/nsm/suripcap/` hoặc SOC PCAP UI |
| Nhà cung cấp/model LLM | soar/ai/llm | chọn theo mục 12 spec |
| Model embedding | (Phase 4) | — |
