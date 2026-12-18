#!/usr/bin/env bash
# Chạy TRÊN VM5, do BẠN chạy:   sudo bash ~/soar-deploy/new/scripts/user_install_rag_vm5.sh [BUNDLE_DIR]
#
# Cài RAG ngữ nghĩa offline (docs/RAG_SEMANTIC.md §5): wheel torch/faiss/sentence-transformers vào venv của app,
# model vào /var/lib/soar/models, chỉ mục ghi ở /var/lib/soar/rag_index.
# BUNDLE_DIR (mặc định ~/rag-bundle) chứa model.tgz, rag-pins.txt, wheels/, SHA256SUMS (từ data/vm5_rag_bundle/).
# Không đụng executor/LIVE, /etc/soar/secrets.env, hay code trong /opt/soar/app. Chỉ cài gói CHƯA có trong requirements.lock.
# Rollback RAG: xoá 3 dòng SOAR_RAG_*/HF_HUB_OFFLINE trong scripts/soar-app.service rồi sync + user_run_vm5.sh (về TF-IDF).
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
for a in "$@"; do
  case "$a" in
    -*) echo "dùng: user_install_rag_vm5.sh [BUNDLE_DIR]" >&2; exit 2 ;;
    *) bundle=$a ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "cần root (sudo bash ...)" >&2; exit 2; }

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

echo "== 4. xoá drop-in cũ (nếu có); đường dẫn RAG nằm trong scripts/soar-app.service, áp bằng user_run_vm5.sh"
rm -f "$DROPIN"
echo "XONG. Chạy tiếp: sudo bash ~/soar-deploy/new/scripts/user_sync_vm5.sh && sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh"
