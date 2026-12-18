#!/usr/bin/env bash
# Chạy TRÊN VM5, do BẠN chạy:   sudo bash ~/soar-deploy/new/scripts/user_install_rag_vm5.sh [BUNDLE_DIR] [--rollback]
#
# Cài RAG ngữ nghĩa offline (docs/RAG_SEMANTIC.md §5): wheel torch/faiss/sentence-transformers vào venv của app,
# model vào /var/lib/soar/models, chỉ mục ghi ở /var/lib/soar/rag_index, rồi trỏ dịch vụ tới đó bằng drop-in systemd.
# BUNDLE_DIR (mặc định ~/rag-bundle) chứa model.tgz, rag-pins.txt, wheels/, SHA256SUMS (từ data/vm5_rag_bundle/).
# Không đụng executor/LIVE, /etc/soar/secrets.env, hay code trong /opt/soar/app. Chỉ cài gói CHƯA có trong requirements.lock.
# --rollback: bỏ drop-in và restart (VM5 quay về TF-IDF); không gỡ wheel/model.
# Mã thoát: 0 đạt · 1 không đạt · 2 dùng sai.
set +x
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

APP=/opt/soar/app
PY=$APP/.venv/bin/python
SERVICE=soar-app
DROPIN_DIR=/etc/systemd/system/$SERVICE.service.d
DROPIN=$DROPIN_DIR/rag.conf
MODELS=/var/lib/soar/models
INDEX=/var/lib/soar/rag_index
MODEL_DIR=$MODELS/models--sentence-transformers--paraphrase-multilingual-MiniLM-L12-v2

bundle=${HOME:-/root}/rag-bundle
[[ -n "${SUDO_USER:-}" ]] && bundle=$(getent passwd "$SUDO_USER" | cut -d: -f6)/rag-bundle
rollback=0
for a in "$@"; do
  case "$a" in
    --rollback) rollback=1 ;;
    -*) echo "dùng: user_install_rag_vm5.sh [BUNDLE_DIR] [--rollback]" >&2; exit 2 ;;
    *) bundle=$a ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "cần root (sudo bash ...)" >&2; exit 2; }

restart_and_show() {
  systemctl daemon-reload
  systemctl restart "$SERVICE"
  sleep 25
  systemctl is-active "$SERVICE" || { echo "[LỖI] dịch vụ không active"; journalctl -u "$SERVICE" -n 30 --no-pager | sed -E 's/bot[0-9]+:[A-Za-z0-9_-]+/bot***/g'; exit 1; }
  echo "-- rag_backend trong journal:"
  journalctl -u "$SERVICE" --since "-2min" --no-pager | grep -E "rag_backend" | tail -1 | sed -E 's/bot[0-9]+:[A-Za-z0-9_-]+/bot***/g'
  echo "-- executor (phải DRY-RUN):"
  journalctl -u "$SERVICE" --since "-2min" --no-pager | grep -i -E "dry-run|executor" | tail -2 | sed -E 's/bot[0-9]+:[A-Za-z0-9_-]+/bot***/g'
}

if [[ $rollback -eq 1 ]]; then
  rm -f "$DROPIN"; echo "đã bỏ $DROPIN"; restart_and_show; exit 0
fi

[[ -f "$bundle/SHA256SUMS" && -f "$bundle/model.tgz" && -d "$bundle/wheels" ]] || { echo "thiếu bundle ở $bundle" >&2; exit 1; }
[[ -x "$PY" ]] || { echo "không thấy $PY" >&2; exit 1; }
if systemctl cat "$SERVICE" 2>/dev/null | grep -q "SOAR_EXECUTOR_LIVE=1"; then echo "[LỖI] dịch vụ đang LIVE; dừng" >&2; exit 1; fi

echo "== 1. kiểm sha256 bundle"
(cd "$bundle" && sha256sum --quiet -c SHA256SUMS) && echo "  [OK] khớp"

echo "== 2. cài wheel (chỉ gói chưa có trong requirements.lock, --no-index --no-deps)"
have=$(sed -E 's/[=;<> ].*//; s/_/-/g' "$APP/requirements.lock" | grep -E '^[A-Za-z0-9]' | tr 'A-Z' 'a-z')
todo=$(mktemp); trap 'rm -f "$todo"' EXIT
while IFS= read -r line; do
  n=$(echo "${line%%==*}" | tr 'A-Z_' 'a-z-')
  grep -qxF "$n" <<<"$have" || echo "$line" >>"$todo"
done <"$bundle/rag-pins.txt"
echo "  $(wc -l <"$todo") gói sẽ cài"
"$PY" -m pip install --no-index --no-deps --find-links "$bundle/wheels" -r "$todo" -q

echo "== 3. model + thư mục chỉ mục"
install -d -o soar -g soar -m 750 "$MODELS" "$INDEX"
if [[ ! -d "$MODEL_DIR" ]]; then tar -C "$MODELS" -xzf "$bundle/model.tgz"; chown -R soar:soar "$MODEL_DIR"; fi
chmod -R u=rwX,g=rX,o= "$MODELS"

echo "== 4. drop-in systemd + restart"
install -d -m 755 "$DROPIN_DIR"
printf '[Service]\nEnvironment=SOAR_RAG_MODEL_PATH=%s\nEnvironment=SOAR_RAG_INDEX_DIR=%s\nEnvironment=HF_HUB_OFFLINE=1\n' "$MODEL_DIR" "$INDEX" >"$DROPIN"
restart_and_show
echo "XONG. Gỡ: sudo bash $0 --rollback"
