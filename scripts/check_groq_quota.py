"""1 request nhỏ (~90 token) tới Groq: in mã trạng thái + header hạn mức, KHÔNG in khóa.
Chạy trên VM5: sudo -u soar /opt/soar/app/.venv/bin/python -B /opt/soar/app/scripts/check_groq_quota.py
Lưu ý: header chỉ cho RPD (yêu cầu/ngày) và TPM; TPD (token/ngày) chỉ lộ trong thân 429 khi gửi request cỡ thật."""

import re
import sys

import httpx

sys.path.insert(0, "/opt/soar/app")
from soar.smoke_live import load_env_file  # noqa: E402

HEADERS = (
    "retry-after",
    "x-ratelimit-limit-requests",
    "x-ratelimit-remaining-requests",
    "x-ratelimit-limit-tokens",
    "x-ratelimit-remaining-tokens",
    "x-ratelimit-reset-requests",
    "x-ratelimit-reset-tokens",
)

key = load_env_file("/etc/soar/secrets.env")["GROQ_API_KEY"]
r = httpx.post(
    "https://api.groq.com/openai/v1/chat/completions",
    timeout=30,
    headers={"Authorization": "Bearer " + key},
    json={"model": "openai/gpt-oss-20b", "max_tokens": 16, "messages": [{"role": "user", "content": "ok"}]},
)
print("status", r.status_code)
for h in HEADERS:
    if h in r.headers:
        print(h, r.headers[h])
if r.status_code != 200:
    print(re.sub(r"org_\w+", "org_*", r.json().get("error", {}).get("message", ""))[:300])
else:
    print("usage", r.json().get("usage", {}).get("total_tokens"))
