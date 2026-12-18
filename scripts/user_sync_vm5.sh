#!/usr/bin/env bash
# Chạy TRÊN VM5 bằng root:  sudo bash ~/soar-deploy/new/scripts/user_sync_vm5.sh   (rồi chạy user_run_vm5.sh)
# = scripts/install_soar_app.md §2: đồng bộ ~/soar-deploy/new -> /opt/soar/app, GIỮ config/analysts.yaml và .venv,
# chủ root:soar (D44). Sao lưu code + analysts.yaml vào ~/bak-<ngày>/ trước. Không đụng /etc/soar, /var/lib/soar, secrets.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
APP=/opt/soar/app
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
[[ $EUID -eq 0 ]] || { echo "cần root" >&2; exit 2; }
for d in soar config scripts requirements.lock; do [[ -e $SRC/$d ]] || { echo "thiếu $SRC/$d" >&2; exit 1; }; done
[[ -f $APP/config/analysts.yaml && -x $APP/.venv/bin/python ]] || { echo "$APP thiếu analysts.yaml hoặc .venv" >&2; exit 1; }
home=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)
bak=$home/bak-$(date +%Y%m%d-%H%M); mkdir -p "$bak"
tar -C "$APP" -czf "$bak/opt-soar-app-code.tgz" soar config scripts docs requirements.lock 2>/dev/null || true
echo "sao lưu: $bak/opt-soar-app-code.tgz"
stage=$(mktemp -d /tmp/soar-stage.XXXXXX); trap 'rm -rf "$stage"' EXIT
cp -r "$SRC"/. "$stage"/ && chmod -R u=rwX,go=rX "$stage"
opts="-a --delete --chown=root:soar --chmod=u=rwX,g=rX,o= --exclude=__pycache__"
for d in soar scripts docs; do [[ -d $stage/$d ]] && rsync $opts "$stage/$d/" "$APP/$d/"; done
rsync $opts --exclude=analysts.yaml "$stage/config/" "$APP/config/"
install -o root -g soar -m 640 "$stage/requirements.lock" "$APP/requirements.lock"
chown root:soar "$APP/config/analysts.yaml"; chmod 640 "$APP/config/analysts.yaml"
diff -rq -x __pycache__ "$SRC/soar" "$APP/soar" && diff -rq -x analysts.yaml "$SRC/config" "$APP/config" && echo "[OK] đồng bộ khớp"
ls -ld "$APP" "$APP/config/analysts.yaml" "$APP/.venv" | awk '{print $1,$3":"$4,$NF}'
