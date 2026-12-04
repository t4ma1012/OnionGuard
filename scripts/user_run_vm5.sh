#!/usr/bin/env bash
# Chạy TRÊN VM5, do BẠN chạy:   sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh [--dry-run]
#
# Áp lại chủ/quyền của /opt/soar/app (root:soar, soar chỉ đọc — xem CAU_HOI 30/D44; thư mục 750; file
# u=rwX,g=rX,o=), cài lại soar-app.service,
# daemon-reload, enable, restart rồi kiểm tra. Executor phải là DRY-RUN; thấy LIVE thì dừng dịch vụ.
# KHÔNG đổi gì trong /etc/soar, /var/lib/soar, /var/log/soar. Không đọc, không in file bí mật.
# Mã thoát: 0 đạt · 1 có mục không đạt · 2 dùng sai.
set +x
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

APP=/opt/soar/app
UNIT_DST=/etc/systemd/system/soar-app.service
SECRETS=/etc/soar/secrets.env
AUDIT=/var/log/soar/audit.jsonl
BACKUP_DIR=/var/backups
SERVICE=soar-app
SERVICE_USER=soar
WRITABLE="/var/lib/soar /var/log/soar"
BANNER_WAIT=60
SETTLE=20

HERE=$(cd "$(dirname "$0")" && pwd -P)
SRC=$(dirname "$HERE")
UNIT_SRC="$HERE/soar-app.service"

failures=0
step() { echo; echo "== $1"; }
ok() { echo "  [OK]   $1"; }
bad() { echo "  [LỖI]  $1"; failures=$((failures + 1)); }
note() { echo "  [!]    $1"; }
stop_here() { echo; echo "DỪNG: $1"; echo "KẾT QUẢ: $failures mục KHÔNG đạt."; exit 1; }
mask() { sed -E 's/bot[0-9]+:[A-Za-z0-9_-]+/bot***/g; s/(AIza|AQ\.)[A-Za-z0-9_-]{10,}/***/g; s/^/         /'; }
as_soar() { runuser -u "$SERVICE_USER" -- sh -c 'cd "$1" && shift && "$@"' sh "$APP" "$@"; }
prop() { systemctl show "$SERVICE" -p "$1" --value; }

dry=0
case "${1:-}" in
  "") ;;
  --dry-run) dry=1 ;;
  *) echo "dùng: user_run_vm5.sh [--dry-run]" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { echo "dùng: user_run_vm5.sh [--dry-run]" >&2; exit 2; }
[[ "$(id -u)" == "0" ]] || { echo "cần chạy bằng sudo" >&2; exit 2; }
case "$HERE/" in
  "$APP"/*) echo "đừng chạy bản nằm trong $APP: user soar sửa được file đó mà bạn đang chạy bằng root" >&2; exit 2 ;;
esac
[[ "$dry" == 0 ]] || echo "== DRY-RUN: không đổi file, không đụng dịch vụ"

step "1. Điều kiện"
for f in soar/app.py .venv/bin/python config/settings.yaml config/analysts.yaml; do
  [[ -e "$APP/$f" ]] || bad "thiếu $APP/$f"
done
[[ -f "$UNIT_SRC" ]] || bad "thiếu $UNIT_SRC"
[[ "$failures" == 0 ]] || stop_here "chưa đủ file, không đổi gì"
if diff -rq -x __pycache__ "$SRC/soar" "$APP/soar" >/dev/null 2>&1 \
  && diff -rq -x analysts.yaml "$SRC/config" "$APP/config" >/dev/null 2>&1; then
  ok "code và cấu hình trong $APP khớp bản ở $SRC"
else
  bad "code hoặc cấu hình trong $APP KHÁC bản ở $SRC"
  stop_here "đồng bộ lại (install_soar_app.md mục 1-2) rồi chạy lại; không đổi gì"
fi
if [[ -L "$SECRETS" ]]; then
  bad "$SECRETS là symlink"
  stop_here "sửa rồi chạy lại; không đổi gì"
elif [[ -f "$SECRETS" ]]; then
  mode=$(stat -c '%U:%G:%a' "$SECRETS")
  case "$mode" in
    "root:$SERVICE_USER:640" | "root:$SERVICE_USER:440") ok "$SECRETS $mode, không đọc nội dung" ;;
    *)
      bad "$SECRETS đang là $mode: người khác có thể đọc hoặc sửa khóa (cần root:$SERVICE_USER:640)"
      stop_here "sửa chủ/quyền rồi chạy lại; không đổi gì" ;;
  esac
  if [[ "$(ls -ld -- "$SECRETS" | cut -d' ' -f1)" == *+ ]]; then
    bad "$SECRETS có ACL riêng (xem: getfacl $SECRETS; bỏ: setfacl -b)"
    stop_here "bỏ ACL rồi chạy lại; không đổi gì"
  fi
else
  bad "$SECRETS không có: dịch vụ sẽ chỉ chạy chế độ dọn dẹp"
fi

step "2. File unit sắp cài: $UNIT_SRC"
# kiểm và cài cùng một bản chụp: file nguồn có đổi giữa chừng cũng không lọt
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$UNIT_SRC" "$work/soar-app.service"
UNIT_SRC="$work/soar-app.service"
before=$failures
for line in "User=$SERVICE_USER" "Group=$SERVICE_USER" NoNewPrivileges=true ProtectSystem=strict \
  "ReadWritePaths=$WRITABLE" UnsetEnvironment=SOAR_EXECUTOR_LIVE; do
  grep -qxF -- "$line" "$UNIT_SRC" || bad "thiếu dòng: $line"
done
[[ "$(grep -cE '^[[:space:]]*ReadWritePaths=' "$UNIT_SRC")" == 1 ]] || bad "phải có đúng một dòng ReadWritePaths="
[[ "$(grep -cE '^[[:space:]]*(User|Group)=' "$UNIT_SRC")" == 2 ]] || bad "User=/Group= bị khai báo thêm"
if grep -qE '^[[:space:]]*Exec[A-Za-z]*=[-@:|]*[+!]' "$UNIT_SRC"; then bad "có lệnh Exec chạy bằng quyền root (+ hoặc !)"; fi
if grep -v '^[[:space:]]*#' "$UNIT_SRC" | grep SOAR_EXECUTOR_LIVE | grep -qvxF UnsetEnvironment=SOAR_EXECUTOR_LIVE; then
  bad "file unit nhắc tới SOAR_EXECUTOR_LIVE ngoài dòng UnsetEnvironment"
fi
[[ "$failures" == "$before" ]] || stop_here "file unit không đúng mẫu an toàn; không đổi gì"
ok "đủ ProtectSystem=strict, NoNewPrivileges=true, ReadWritePaths=$WRITABLE"

step "3. Chủ và quyền của $APP"
# D44: soar không còn ghi được code của chính nó (chỉ là group, không là owner). Cập nhật code sau này
# luôn cần root (xem install_soar_app.md mục 2) — chủ ý, để dịch vụ chạy bằng soar không tự sửa được mình
# và để "sudo -u soar" không còn đủ sửa code.
if [[ "$dry" == 1 ]]; then
  note "sẽ chạy: chown -R root:$SERVICE_USER $APP && chmod -R u=rwX,g=rX,o= $APP"
else
  chown -R "root:$SERVICE_USER" "$APP"
  chmod -R u=rwX,g=rX,o= "$APP"
  wrong=$(find "$APP" ! -type l \( ! -user root -o ! -group "$SERVICE_USER" -o -perm /027 \) | head -3)
  if [[ -z "$wrong" ]]; then ok "root:$SERVICE_USER, nhóm không ghi, người khác không vào"; else
    bad "còn file sai chủ/quyền: $wrong"; fi
fi
if [[ "$dry" == 0 ]]; then
  as_soar .venv/bin/python -B -c "import soar.app" || { bad "user $SERVICE_USER không import được soar.app"; stop_here "không cài unit"; }
  ok "user $SERVICE_USER import được soar.app"
fi

step "4. Cài unit"
if [[ "$dry" == 1 ]]; then
  if cmp -s "$UNIT_SRC" "$UNIT_DST"; then note "unit đang cài đã giống bản mới"; else
    note "unit sẽ đổi (dòng '>' là bản mới):"; { diff "$UNIT_DST" "$UNIT_SRC" || true; } | mask; fi
else
  if [[ -f "$UNIT_DST" ]]; then
    backup="$BACKUP_DIR/$SERVICE.service.$(date -u +%Y%m%d-%H%M%S)"
    cp -p "$UNIT_DST" "$backup"
    note "bản cũ: $backup"
  fi
  install -o root -g root -m 644 "$UNIT_SRC" "$UNIT_DST"
  if out=$(systemd-analyze verify "$UNIT_DST" 2>&1); then ok "systemd-analyze verify"; else
    bad "systemd-analyze verify báo lỗi:"; mask <<<"$out"; stop_here "không restart; khôi phục từ bản cũ ở trên"; fi
  systemctl daemon-reload
  ok "daemon-reload"
fi

step "5. Sandbox hiệu lực (kể cả drop-in)"
echo "  \$ systemctl show $SERVICE -p ProtectSystem -p ReadWritePaths"
systemctl show "$SERVICE" -p ProtectSystem -p ReadWritePaths | mask
before=$failures
dropins=$(prop DropInPaths)
[[ -z "$dropins" ]] || bad "có drop-in (đổi được User, Exec*, sandbox): $dropins"
[[ "$(prop User)" == "$SERVICE_USER" && "$(prop Group)" == "$SERVICE_USER" ]] || bad "User/Group hiệu lực không phải $SERVICE_USER"
writable=$(prop ReadWritePaths)
for entry in $writable; do
  path="${entry#[-+]}"
  path="${path%/}"
  if [[ "$APP/" == "$path/"* || "$path/" == "$APP/"* ]]; then
    bad "$APP nằm trong ReadWritePaths (mục '$entry'): dịch vụ sửa được code của chính nó"
  fi
done
sorted() { tr ' ' '\n' <<<"$1" | sort | tr '\n' ' '; }
[[ "$(sorted "$writable")" == "$(sorted "$WRITABLE")" ]] || bad "ReadWritePaths phải đúng là: $WRITABLE"
[[ "$(prop ProtectSystem)" == "strict" ]] || bad "ProtectSystem không phải strict"
[[ "$(prop NoNewPrivileges)" == "yes" ]] || bad "NoNewPrivileges không bật"
[[ "$(prop Environment)" != *SOAR_EXECUTOR_LIVE* ]] || bad "có drop-in đặt SOAR_EXECUTOR_LIVE"
[[ "$(prop UnsetEnvironment)" == *SOAR_EXECUTOR_LIVE* ]] || bad "UnsetEnvironment không còn gỡ SOAR_EXECUTOR_LIVE"
if [[ "$failures" != "$before" ]]; then
  stop_here "KHÔNG restart. Xem: systemctl cat $SERVICE ; bỏ drop-in: sudo systemctl revert $SERVICE"
fi
ok "dịch vụ chỉ ghi được $WRITABLE; không có cờ chặn thật"

if [[ "$dry" == 1 ]]; then
  step "6. (dry-run) sẽ chạy: systemctl enable $SERVICE ; systemctl restart $SERVICE ; kiểm tra log và audit"
  echo
  [[ "$failures" == 0 ]] || stop_here "xem các mục [LỖI]"
  echo "KẾT QUẢ: dry-run đạt. Chạy lại không có --dry-run để cài."
  exit 0
fi

step "6. Bật cùng máy và khởi động lại"
systemctl enable "$SERVICE" >/dev/null 2>&1 || bad "systemctl enable thất bại"
since=$(date +%s)
systemctl restart "$SERVICE" || bad "systemctl restart thất bại"

step "7. Dòng khởi động (executor phải là DRY-RUN)"
banner=""
for ((waited = 0; waited < BANNER_WAIT; waited++)); do
  banner=$(journalctl -u "$SERVICE" --since "@$since" -o cat --no-pager 2>/dev/null | grep -m1 '^soar\.app: ' || true)
  [[ -z "$banner" ]] || break
  sleep 1
done
[[ -z "$banner" ]] || mask <<<"$banner"
case "$banner" in
  *executor=LIVE*) systemctl stop "$SERVICE" || true; bad "executor=LIVE: đã DỪNG dịch vụ" ;;
  *"CHẾ ĐỘ DỌN DẸP"*) bad "dịch vụ ở chế độ dọn dẹp (file bí mật thiếu hoặc hỏng)" ;;
  *LLM=openai_compat:*"Telegram=on"*executor=DRY-RUN*)
    ok "LLM thật + Telegram bật, executor=DRY-RUN"
    [[ "$banner" != *"analysts=0"* ]] || bad "không có người duyệt nào (config/analysts.yaml)" ;;
  "") bad "không thấy dòng khởi động trong ${BANNER_WAIT}s" ;;
  *) bad "dòng khởi động không như mong đợi" ;;
esac

step "8. Dịch vụ có đứng vững ${SETTLE}s không"
restarts=$(prop NRestarts)
sleep "$SETTLE"
state=$(systemctl is-active "$SERVICE" || true)
if [[ "$state" == "active" && "$(prop NRestarts)" == "$restarts" ]]; then ok "active, không tự khởi động lại"; else
  bad "trạng thái $state, NRestarts $restarts -> $(prop NRestarts)"; fi
[[ "$(systemctl is-enabled "$SERVICE" || true)" == "enabled" ]] && ok "enabled" || bad "chưa enabled"

step "9. Audit log"
if out=$(as_soar .venv/bin/python -B -m soar.common.audit verify "$AUDIT" 2>&1); then ok "chuỗi audit hợp lệ"; else
  bad "audit không hợp lệ:"; tail -3 <<<"$out" | mask; fi

step "10. LLM và Telegram có nhận khóa không (không in khóa)"
rc=0
unverified=""
out=$(as_soar .venv/bin/python -B -m soar.smoke_live --check-keys --env-file "$SECRETS" --config config/settings.yaml 2>&1) || rc=$?
mask <<<"$out"
case "$rc" in
  0) ok "cả hai khóa được chấp nhận" ;;
  1) bad "có khóa bị từ chối hoặc thiếu" ;;
  3) note "CHƯA xác minh được khóa (mạng, máy chủ bận hoặc trả lời lạ): chạy lại script sau"
     unverified=" Khóa API CHƯA được xác minh." ;;
  *) bad "không kiểm được khóa (mã $rc)" ;;
esac

step "11. 15 dòng log cuối"
journalctl -u "$SERVICE" --since "@$since" -n 15 --no-pager | mask

step "12. Chốt quyền $APP (D44: soar chỉ đọc)"
ls -ld -- "$APP"
wrong_top=$(find "$APP" -maxdepth 0 \( ! -user root -o ! -group "$SERVICE_USER" -o -perm /027 \))
if [[ -z "$wrong_top" ]]; then ok "$APP là root:$SERVICE_USER, người khác không ghi"; else
  bad "$APP không đúng root:$SERVICE_USER hoặc người khác còn ghi được (xem dòng ls -ld trên)"; fi

echo
[[ "$failures" == 0 ]] || stop_here "xem các mục [LỖI]; gỡ: sudo systemctl disable --now $SERVICE"
echo "KẾT QUẢ: đạt. Dịch vụ chạy DRY-RUN.$unverified"
