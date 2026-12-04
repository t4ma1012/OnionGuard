"""The two scripts the operator runs as root, and the SSH gate, with every system program mocked."""

from __future__ import annotations

import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

from soar.response.executor import WRAPPER
from tests.safety.victim import FakeVictim

AID = "ACT-20261203-0badc0de"
PATH_LINE = "export PATH=/usr/sbin:/usr/bin:/sbin:/bin"


def command(*args: str) -> str:
    """Exactly what SshVictimShell sends."""
    return " ".join(["sudo", "-n", WRAPPER, *(shlex.quote(a) for a in args)])


def test_gate_passes_what_the_executor_sends(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    assert victim.gate(command("add", AID, "10.10.10.10", "30")) == 0 and len(victim.rules()) == 1
    assert victim.gate(command("check", AID, "10.10.10.10")) == 0
    assert victim.gate(command("list")) == 0
    assert victim.gate(command("remove", AID, "10.10.10.10")) == 0 and victim.rules() == []


@pytest.mark.parametrize(
    "wish",
    [
        "", "id", "bash", "sudo -n /usr/sbin/iptables -F", f"sudo {WRAPPER} list", f"sudo -n {WRAPPER}",
        f"sudo -n {WRAPPER} gate", f"sudo -n {WRAPPER} list; id", f"sudo -n {WRAPPER} list\nid",
        f"sudo -n {WRAPPER} add {AID} 10.10.10.10 30 x", f"sudo -n {WRAPPER} add {AID} 10.10.10.10 $(id)",
        f"sudo -n {WRAPPER} check {AID} 10.10.1.30", f"sudo -n -u root {WRAPPER} list",
    ],
)
def test_gate_refuses_everything_else(tmp_path: Path, wish: str) -> None:
    victim = FakeVictim(tmp_path)
    assert victim.gate(wish) == 2 and victim.rules() == [] and victim.timers() == []


def put(directory: Path, name: str, body: str) -> None:
    (directory / name).write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
    (directory / name).chmod(0o755)


def rewrite(source: str, values: dict[str, object], bin_dir: Path) -> str:
    for name, value in values.items():
        line = next(x for x in source.splitlines() if x.startswith(f"{name}="))
        source = source.replace(line, f"{name}={value}")
    assert PATH_LINE in source
    return source.replace(PATH_LINE, f"export PATH={bin_dir}:/usr/bin:/bin")


# --- user_run_vm5.sh -----------------------------------------------------------------------------

BANNER = "soar.app: LLM=openai_compat:m; Telegram=on; analysts=1; executor=DRY-RUN"
WRITABLE = "/var/lib/soar /var/log/soar"


class Vm5:
    def __init__(self, root: Path) -> None:
        self.root, self.app, src, bin_dir, props = root, root / "app", root / "src", root / "bin", root / "props"
        app_dirs = (self.app / "soar", self.app / "config", self.app / ".venv/bin")
        for directory in (*app_dirs, src / "scripts", bin_dir, props):
            directory.mkdir(parents=True)
        (self.app / "soar/app.py").write_text("pass\n", encoding="utf-8")
        (self.app / "config/settings.yaml").write_text("a: 1\n", encoding="utf-8")
        (self.app / "config/analysts.yaml").write_text("analysts: [x]\n", encoding="utf-8")
        shutil.copytree(self.app / "soar", src / "soar")
        shutil.copytree(self.app / "config", src / "config")
        (src / "config/analysts.yaml").write_text("analysts: []\n", encoding="utf-8")
        self.key_check = root / "key-check-rc"
        put(self.app / ".venv/bin", "python", f'''echo "$@" >> {root}/python.log
[[ " $* " != *" --check-keys "* || ! -f {self.key_check} ]] || exit "$(<{self.key_check})"
exit 0''')
        (root / "secrets.env").write_text("TELEGRAM_BOT_TOKEN=SECRET-VALUE\n", encoding="utf-8")
        self.unit_dst = root / "installed.service"
        self.unit_dst.write_text("old\n", encoding="utf-8")
        self.unit_src = src / "scripts/soar-app.service"
        shutil.copy("scripts/soar-app.service", self.unit_src)
        self.journal = root / "journal"
        self.journal.write_text(BANNER + "\n", encoding="utf-8")
        self.props = props
        for name, value in (
            ("ProtectSystem", "strict"), ("ReadWritePaths", WRITABLE), ("NoNewPrivileges", "yes"),
            ("Environment", "PYTHONUNBUFFERED=1"), ("UnsetEnvironment", "SOAR_EXECUTOR_LIVE"), ("NRestarts", "0"),
            ("DropInPaths", ""), ("User", "soar"), ("Group", "soar"),
        ):
            (props / name).write_text(value, encoding="utf-8")
        put(bin_dir, "id", "echo 0")
        put(bin_dir, "systemctl", f'''echo "$@" >> {root}/systemctl.log
case "$1" in
  show) shift 2; value=0; [[ " $* " == *" --value "* ]] && value=1
        while [[ $# -gt 0 ]]; do
          if [[ "$1" == -p ]]; then
            if [[ $value == 1 ]]; then cat {props}/"$2"; echo; else echo "$2=$(cat {props}/"$2")"; fi; shift
          fi; shift
        done ;;
  is-active) echo active ;;
  is-enabled) echo enabled ;;
esac''')
        put(bin_dir, "runuser", 'shift 3\nexec "$@"')
        put(bin_dir, "chown", f'echo "$@" >> {root}/chown.log')
        put(bin_dir, "find", "exit 0")
        put(bin_dir, "ls", f'[[ ! -f {root}/acl ]] || {{ echo "-rw-r-----+ 1 root soar"; exit 0; }}\nexec /bin/ls "$@"')
        self.secrets_mode = root / "secrets-mode"
        put(bin_dir, "stat", f"cat {self.secrets_mode} 2>/dev/null || echo root:soar:640")
        put(bin_dir, "install", 'cp "${@: -2:1}" "${@: -1}"')
        put(bin_dir, "journalctl", f"cat {self.journal}")
        put(bin_dir, "systemd-analyze", "exit 0")
        put(bin_dir, "sleep", "exit 0")
        self.script = src / "scripts/user_run_vm5.sh"
        self.script.write_text(rewrite(Path("scripts/user_run_vm5.sh").read_text(encoding="utf-8"), {
            "APP": self.app, "UNIT_DST": self.unit_dst, "SECRETS": root / "secrets.env", "AUDIT": root / "audit",
            "BACKUP_DIR": root, "BANNER_WAIT": 2, "SETTLE": 0,
        }, bin_dir), encoding="utf-8")

    def run(self, *args: str, script: Path | None = None) -> tuple[int, str]:
        p = subprocess.run(["bash", str(script or self.script), *args], capture_output=True, text=True, timeout=60)
        assert "SECRET-VALUE" not in p.stdout + p.stderr
        return p.returncode, p.stdout + p.stderr

    def systemctl(self) -> list[str]:
        log = self.root / "systemctl.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    def untouched(self) -> bool:
        changing = [x for x in self.systemctl() if not x.startswith(("show", "is-"))]
        return not changing and not (self.root / "chown.log").exists() and self.unit_dst.read_text() == "old\n"


def test_vm5_dry_run_changes_nothing(tmp_path: Path) -> None:
    vm = Vm5(tmp_path)
    code, out = vm.run("--dry-run")
    assert code == 0 and "dry-run đạt" in out, out
    assert vm.untouched() and not (vm.root / "python.log").exists()  # nothing owned by soar is even run


def test_vm5_install_sets_ownership_and_proves_the_code_is_read_only(tmp_path: Path) -> None:
    vm = Vm5(tmp_path)
    code, out = vm.run()
    assert code == 0 and "KẾT QUẢ: đạt" in out, out
    assert f"ReadWritePaths={WRITABLE}" in out and "ProtectSystem=strict" in out
    assert (vm.root / "chown.log").read_text().strip() == f"-R root:soar {vm.app}"
    assert "root:soar, người khác không ghi" in out  # D44: soar no longer owns its own code
    assert (vm.app / "config/analysts.yaml").stat().st_mode & 0o777 == 0o640
    assert (vm.app / "soar").stat().st_mode & 0o777 == 0o750
    for wanted in ("daemon-reload", "enable soar-app", "restart soar-app"):
        assert wanted in vm.systemctl()
    assert vm.unit_dst.read_text() == vm.unit_src.read_text()


@pytest.mark.parametrize("extra", ["{app}", "-{app}", "{app}/soar", "{parent}", "/"])
def test_vm5_refuses_a_service_that_could_write_its_own_code(tmp_path: Path, extra: str) -> None:
    vm = Vm5(tmp_path)
    (vm.props / "ReadWritePaths").write_text(f"{WRITABLE} {extra.format(app=vm.app, parent=vm.root)}")
    code, out = vm.run()
    assert code == 1 and "nằm trong ReadWritePaths" in out, out
    assert "restart soar-app" not in vm.systemctl()


def test_vm5_never_leaves_a_live_executor(tmp_path: Path) -> None:
    vm = Vm5(tmp_path / "dropin")
    (vm.props / "Environment").write_text("SOAR_EXECUTOR_LIVE=1")
    assert vm.run()[0] == 1 and "restart soar-app" not in vm.systemctl()
    vm = Vm5(tmp_path / "banner")
    vm.journal.write_text(BANNER.replace("DRY-RUN", "LIVE") + "\n")
    code, out = vm.run()
    assert code == 1 and "stop soar-app" in vm.systemctl(), out


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("User=soar", "User=root"),
        ("ReadWritePaths=/var/lib/soar /var/log/soar", "ReadWritePaths=/var/lib/soar /var/log/soar /opt/soar/app"),
        ("ProtectSystem=strict", "ProtectSystem=full"),
        ("NoNewPrivileges=true", "NoNewPrivileges=false"),
        ("[Install]", "ExecStartPre=+/bin/true\n[Install]"),
        ("[Install]", "Environment=SOAR_EXECUTOR_LIVE=1\n[Install]"),
    ],
)
def test_vm5_refuses_a_weakened_unit_file(tmp_path: Path, old: str, new: str) -> None:
    vm = Vm5(tmp_path)
    text = vm.unit_src.read_text(encoding="utf-8")
    assert old in text
    vm.unit_src.write_text(text.replace(old, new), encoding="utf-8")
    assert vm.run()[0] == 1 and vm.untouched()


def test_vm5_refuses_stale_code_and_a_copy_the_service_user_can_edit(tmp_path: Path) -> None:
    vm = Vm5(tmp_path)
    (vm.app / "soar/app.py").write_text("changed\n", encoding="utf-8")
    assert vm.run()[0] == 1 and vm.untouched()
    inside = vm.app / "scripts/user_run_vm5.sh"
    inside.parent.mkdir()
    shutil.copy(vm.script, inside)
    assert vm.run(script=inside)[0] == 2 and vm.untouched()


@pytest.mark.parametrize(
    ("prop", "value"), [("DropInPaths", "/etc/systemd/system/soar-app.service.d/x.conf"), ("User", "root")]
)
def test_vm5_refuses_what_a_drop_in_could_change(tmp_path: Path, prop: str, value: str) -> None:
    vm = Vm5(tmp_path)
    (vm.props / prop).write_text(value)
    assert vm.run()[0] == 1 and "restart soar-app" not in vm.systemctl()


def test_vm5_refuses_readable_secrets_and_reports_refused_keys(tmp_path: Path) -> None:
    vm = Vm5(tmp_path / "mode")
    vm.secrets_mode.write_text("root:soar:644\n")
    assert vm.run()[0] == 1 and vm.untouched()
    vm = Vm5(tmp_path / "acl")
    (vm.root / "acl").touch()
    assert vm.run()[0] == 1 and vm.untouched()
    for rc, code, text in ((1, 1, "khóa bị từ chối"), (3, 0, "Khóa API CHƯA được xác minh"), (2, 1, "không kiểm được")):
        vm = Vm5(tmp_path / f"keys{rc}")
        vm.key_check.write_text(str(rc))
        got, out = vm.run()
        assert got == code and text in out, out


# --- user_run_vic.sh -----------------------------------------------------------------------------

ADDRS = ("2: ens33    inet 10.10.1.20/24 scope global ens33", "3: ens34    inet 10.10.10.20/24 scope global ens34")
PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotARealKey soar@vm5"


class Vic:
    def __init__(self, root: Path, addrs: tuple[str, ...] = ADDRS, timers_fire: bool = True) -> None:
        self.victim = FakeVictim(root / "victim", iface="CHANGE_ME")
        bundle, bin_dir = root / "bundle", root / "bin"
        for directory in (bundle, bin_dir, root / "sbin", root / "sudoers.d", root / "home"):
            directory.mkdir()
        self.wrapper, self.sudoers = root / "sbin/soar_contain.sh", root / "sudoers.d/soar-exec"
        self.home, self.user = root / "home/soar-exec", root / "user"
        source = self.victim.script.read_text(encoding="utf-8")
        old = 'SELF="/usr/local/sbin/soar_contain.sh"'
        assert old in source
        (bundle / "soar_contain.sh").write_text(source.replace(old, f'SELF="{self.wrapper}"'), encoding="utf-8")
        (bundle / "soar_exec.pub").write_text(PUB + "\n", encoding="utf-8")
        timers = self.victim.timer_file
        put(bin_dir, "ip", "printf '%s\\n' " + " ".join(shlex.quote(a) for a in addrs))
        put(bin_dir, "id", f'''case "$*" in
  -u) echo 0 ;;
  "-u soar-exec") [[ -f {self.user} ]] && echo 1001 ;;
  "-nG soar-exec") echo soar-exec ;;
esac''')
        put(bin_dir, "useradd", f"touch {self.user}; mkdir -p {self.home}")
        put(bin_dir, "userdel", f"rm -f {self.user}")
        put(bin_dir, "chown", f'echo "$@" >> {root}/chown.log')
        self.marker, self.extra_sudo = root / "installed", root / "extra-sudo"
        put(bin_dir, "passwd", "exit 0")
        put(bin_dir, "visudo", "exit 0")
        put(bin_dir, "sshd", "exit 0")
        put(bin_dir, "ssh-keygen", "echo '256 SHA256:fingerprint (ED25519)'")
        put(bin_dir, "journalctl", "exit 0")
        put(bin_dir, "install", '''if [[ "$1" == -d ]]; then mkdir -p "${@: -1}"; exit 0; fi
mode="${@: -3:1}"; rm -f "${@: -1}"; cp "${@: -2:1}" "${@: -1}"; chmod "$mode" "${@: -1}"''')
        put(bin_dir, "runuser", 'shift 3\nexec "$@"')
        put(bin_dir, "sudo", f'''if [[ "$1" == -l ]]; then
  printf 'Matching Defaults entries for soar-exec on vic:\\n    env_reset\\n\\n'
  echo "User soar-exec may run the following commands on vic:"
  echo "    (root) NOPASSWD: $(awk '{{ print $NF }}' {self.sudoers})"
  cat {self.extra_sudo} 2>/dev/null
  exit 0
fi
[[ "$1" == -n && "$2" == {self.wrapper} ]] || exit 1
shift; exec bash "$@"''')
        put(bin_dir, "systemctl", f'''case "$1" in
  is-system-running) echo running ;;
  is-active) unit="${{@: -1}}"; grep -q "^${{unit%.timer}} " {timers} 2>/dev/null ;;
  stop) [[ "$2" == "soar-ttl-*.timer" ]] && : > {timers}; exit 0 ;;
esac''')
        fire = f'while read -r _ _ script verb id ip; do bash "$script" "$verb" "$id" "$ip"; done < <(cat {timers})'
        if not timers_fire:
            fire = ":"
        put(bin_dir, "sleep", f'echo x >> {root}/slept\n[[ $(wc -l < {root}/slept) -lt 3 ]] || {{ {fire}; }}\nexit 0')
        self.script = bundle / "user_run_vic.sh"
        self.script.write_text(rewrite(Path("scripts/user_run_vic.sh").read_text(encoding="utf-8"), {
            "WRAPPER": self.wrapper, "SUDOERS": self.sudoers, "EXEC_HOME": self.home, "MARKER": self.marker,
            "LOCKDIR": self.victim.state.parent / "lockdir",
            "IPTABLES": self.victim.state.parent / "iptables", "SYSTEMD_RUN": self.victim.state.parent / "systemd-run",
            "HOSTKEY": root / "hostkey.pub", "TTL_WAIT": 60,
        }, bin_dir), encoding="utf-8")

    def run(self, *args: str) -> tuple[int, str]:
        p = subprocess.run(["bash", str(self.script), *args], capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr

    def untouched(self) -> bool:
        return not any(p.exists() for p in (self.user, self.wrapper, self.sudoers))


def test_vic_dry_run_and_wrong_machine_change_nothing(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    vic = Vic(tmp_path / "a")
    code, out = vic.run("--dry-run")
    assert code == 0 and "dry-run đạt" in out and vic.untouched(), out
    other = Vic(tmp_path / "b", addrs=("2: ens33    inet 10.10.1.30/24 scope global ens33",))
    code, out = other.run()
    assert code == 1 and "không phải VIC" in out and other.untouched(), out


def test_vic_install_tests_itself_then_uninstalls_completely(tmp_path: Path) -> None:
    vic = Vic(tmp_path)
    code, out = vic.run()
    assert code == 0 and "KẾT QUẢ: đạt" in out and "VIC tự gỡ rule" in out, out
    assert vic.victim.rules() == [] and vic.victim.timers() == []
    keys = (vic.home / ".ssh/authorized_keys").read_text(encoding="utf-8").strip()
    assert keys == f'from="10.10.1.30",command="{vic.wrapper} gate",restrict,no-pty {PUB}'
    assert vic.sudoers.read_text().strip() == f"soar-exec ALL=(root) NOPASSWD: {vic.wrapper}"
    assert 'LAB_IFACE="ens34"' in vic.wrapper.read_text(encoding="utf-8")

    assert subprocess.run(["bash", str(vic.wrapper), "add", AID, "10.10.10.10", "30"]).returncode == 0
    keep = "INPUT -p tcp --dport 22 -j ACCEPT"
    vic.victim.state.write_text(vic.victim.state.read_text() + keep + "\n", encoding="utf-8")
    code, out = vic.run("--uninstall", "--dry-run")
    assert code == 0 and len(vic.victim.rules()) == 2 and vic.wrapper.exists(), out
    code, out = vic.run("--uninstall")
    assert code == 0 and "đã gỡ hoàn toàn" in out, out
    assert vic.victim.rules() == [keep] and vic.victim.timers() == [] and vic.untouched()
    assert not vic.home.exists() and not vic.marker.exists()


def test_vic_reports_a_failed_self_removal_and_leaves_no_test_rule(tmp_path: Path) -> None:
    vic = Vic(tmp_path, timers_fire=False)
    code, out = vic.run()
    assert code == 1 and "KHÔNG tự gỡ" in out, out
    assert vic.victim.rules() == []


def test_vic_locks_the_home_and_a_second_run_is_allowed(tmp_path: Path) -> None:
    vic = Vic(tmp_path)
    assert vic.run()[0] == 0
    assert f"-R root:soar-exec {vic.home}" in (tmp_path / "chown.log").read_text()
    assert vic.home.stat().st_mode & 0o777 == 0o750
    assert vic.run()[0] == 0


def test_vic_never_touches_an_account_it_did_not_create(tmp_path: Path) -> None:
    vic = Vic(tmp_path)
    vic.user.touch()
    (vic.home / ".ssh").mkdir(parents=True)
    (vic.home / ".ssh/authorized_keys").write_text("someone else's key\n")
    for args in ((), ("--dry-run",), ("--uninstall",)):
        code, out = vic.run(*args)
        assert code == 1 and "không do script này tạo" in out, out
    assert vic.user.exists() and (vic.home / ".ssh/authorized_keys").exists() and not vic.wrapper.exists()
    vic.user.unlink()
    shutil.rmtree(vic.home)
    code, out = vic.run("--uninstall")
    assert code == 1 and "chưa cài gì" in out, out


def test_vic_gives_no_key_when_the_account_may_sudo_more(tmp_path: Path) -> None:
    vic = Vic(tmp_path)
    vic.extra_sudo.write_text("    (ALL) NOPASSWD: /usr/bin/id\n")
    code, out = vic.run()
    assert code == 1 and "không chỉ là wrapper" in out, out
    assert not (vic.home / ".ssh/authorized_keys").exists() and vic.victim.rules() == []
    vic.extra_sudo.unlink()
    assert vic.run()[0] == 0 and (vic.home / ".ssh/authorized_keys").exists()
    vic.extra_sudo.write_text("    (ALL) NOPASSWD: /usr/bin/id\n")  # appeared before a re-install
    assert vic.run()[0] == 1 and not (vic.home / ".ssh/authorized_keys").exists()


def test_vic_uninstall_leaves_a_rule_it_cannot_match_and_its_timer(tmp_path: Path) -> None:
    vic = Vic(tmp_path)
    assert vic.run()[0] == 0
    assert subprocess.run(["bash", str(vic.wrapper), "add", AID, "10.10.10.10", "30"]).returncode == 0
    odd = "INPUT -s 10.10.10.77 -p tcp -m comment --comment SOAR-ACT-20261203-ffffffff -j DROP"
    vic.victim.state.write_text(vic.victim.state.read_text() + odd + "\n", encoding="utf-8")
    code, out = vic.run("--uninstall")
    assert code == 1 and "chưa xóa wrapper/user" in out, out
    assert vic.victim.rules() == [odd] and vic.wrapper.exists() and vic.user.exists()
    # a half-finished uninstall keeps refusing new blocks; installing again lifts that
    late = ["bash", str(vic.wrapper), "add", AID, "10.10.10.10", "30"]
    assert subprocess.run(late).returncode == 1 and vic.victim.rules() == [odd]
    assert vic.run()[0] == 0 and subprocess.run(late).returncode == 0
