#!/usr/bin/env bash
# Chạy TRÊN VM5 bằng user soar:  sudo -n -u soar bash /opt/soar/app/vm5_run.sh [tham số của soar.cli_readonly]
# Chỉ đọc SO bằng key soar_reader. Chỉ ghi vào /var/lib/soar/readonly. Dùng FakeLLM, không cần token.
set -euo pipefail
APP=/opt/soar/app
DATA=/var/lib/soar/readonly
umask 077
# khóa HMAC ký Evidence Bundle: tạo một lần, không ghi đè
[ -f "$DATA/hmac.key" ] || head -c 32 /dev/urandom | base64 > "$DATA/hmac.key"
chmod 600 "$DATA/hmac.key"
export SOAR_HMAC_KEY_FILE="$DATA/hmac.key"
export SOAR_SSH_KNOWN_HOSTS_PATH=/opt/soar/.ssh/known_hosts
export SOAR_CHECKPOINT_DB="$DATA/soar.db" SOAR_AUDIT_PATH="$DATA/audit.jsonl" SOAR_DLQ_PATH="$DATA/dlq.jsonl"
cd "$APP"
exec "$APP/.venv/bin/python" -m soar.cli_readonly --config config/settings.yaml "$@"
