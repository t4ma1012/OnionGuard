# OPEN ITEMS — cần xác minh trên lab thật

Mỗi `TODO(CONFIRM)` trong code phải có một dòng ở đây.

| Mục | Nơi trong code | Cách xác minh |
|---|---|---|
| Tên interface lab của VIC (`ens34`?) | (Phase 6) | `ip a` trên VIC |
| community_id có bật trong Suricata/Zeek của SO không | soar/integration | xem 1 bản ghi eve/conn.log có trường `community_id` |
| Cách lấy PCAP programmatic trên bản SO free | soar/integration/pcap.py | thử `/nsm/suripcap/` hoặc SOC PCAP UI |
| Nhà cung cấp/model LLM | soar/ai/llm | chọn theo mục 12 spec |
| Model embedding | (Phase 4) | — |
| Định dạng Zeek trên SO (JSON với `ts` ISO8601 hay TSV) | `soar/integration/normalize.py` | Xem trực tiếp 1 dòng `/nsm/zeek/logs/current/conn.log` trên SO |
| Đọc nốt phần cuối file Zeek đã xoay trong thư mục ngày | `soar/integration/adapter_a_file.py` | Kiểm tra cấu trúc `/nsm/zeek/logs/YYYY-MM-DD/` trên SO |
| Endpoint, index pattern và cơ chế xác thực Elasticsearch nội bộ trên SO (Adapter B) | `soar/integration/adapter_b_es.py` | Kiểm tra cấu hình Elasticsearch / Elastic Agent trên SO |
| Endpoint REST, OAuth2 token URL và scope của Connect API trên SO Pro (Adapter C) | `soar/integration/adapter_c_connect.py` | Tài liệu Connect API bản Pro khi có license |
| Model ID cuối cùng cho Anthropic / OpenAI-compatible LLM (`llm_model` mặc định `claude-sonnet-4-20250514`) | `soar/ai/llm/anthropic.py`, `soar/common/config.py`, `config/settings.yaml` | Chốt model ID theo tài khoản API & thử nghiệm trên VM5 có NIC-EGRESS |
