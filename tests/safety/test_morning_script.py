"""scripts/morning_vm5.sh with every system path redirected and id/stat/runuser/systemctl mocked."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

SECRET = "sk-VERY-SECRET-value-0123456789"
GOOD_SECRETS = f"# keys\nGEMINI_API_KEY={SECRET}\nTELEGRAM_BOT_TOKEN=123456:{SECRET}\n"
HOSTS = ("generativelanguage.googleapis.com", "api.telegram.org")


class Vm:
    def __init__(self, root: Path, egress: str = "api.anthropic.com:443\n", secrets: str = GOOD_SECRETS) -> None:
        self.root = root
        bin_dir, search = root / "bin", root / "systemd"
        bin_dir.mkdir()
        search.mkdir()
        self.secrets, self.egress, self.open = root / "secrets.env", root / "egress.conf", root / "reachable"
        self.secrets.write_text(secrets, encoding="utf-8", newline="")
        self.egress.write_text(egress, encoding="utf-8")
        (root / "key").write_text("k", encoding="utf-8")
        (root / "fwd4").write_text("0\n", encoding="utf-8")
        (root / "fwd6").write_text("0\n", encoding="utf-8")
        self.open.write_text("".join(f"{h} 443\n" for h in HOSTS), encoding="utf-8")
        (search / "soar-egress.service").write_text("ExecStart=/x /etc/soar/egress.conf\n", encoding="utf-8")
        mocks = {
            "id": 'echo 0',
            "stat": f'case "${{@: -1}}" in {self.secrets}) echo root:soar:640 ;; {root}/key) echo soar:soar:600 ;; '
            "*) echo root:root:644 ;; esac",
            # runuser -u soar -- timeout 6 bash -c SCRIPT [probe host port]
            "runuser": 'if [[ "${@: -1}" == true ]]; then exit 0; fi; '
            f'grep -qx "${{@: -2:1}} ${{@: -1}}" {self.open}',
            "systemctl": f'echo "$@" >> {root}/systemctl.log',
        }
        for name, body in mocks.items():
            (bin_dir / name).write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
            (bin_dir / name).chmod(0o755)
        source = Path("scripts/morning_vm5.sh").read_text(encoding="utf-8")
        for name, value in (
            ("SECRETS", self.secrets), ("EGRESS", self.egress), ("READER_KEY", root / "key"),
            ("IPFWD4", root / "fwd4"), ("IPFWD6", root / "fwd6"), ("SEARCH_DIRS", f'"{search}"'),
        ):
            line = next(x for x in source.splitlines() if x.startswith(f"{name}="))
            source = source.replace(line, f"{name}={value}")
        old = "export PATH=/usr/sbin:/usr/bin:/sbin:/bin"
        assert old in source
        self.script = root / "morning.sh"
        self.script.write_text(source.replace(old, f"export PATH={bin_dir}:/usr/bin:/bin"), encoding="utf-8")

    def run(self, *args: str, trace: bool = False) -> tuple[int, str]:
        command = ["bash", *(["-x"] if trace else []), str(self.script), *args]
        p = subprocess.run(command, capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def backups(self) -> list[Path]:
        return list(self.root.glob("egress.conf.bak-*"))


def test_dry_run_changes_nothing_and_shows_the_plan(tmp_path: Path) -> None:
    vm = Vm(tmp_path)
    code, out = vm.run("--dry-run", "--apply-unit", "soar-egress")
    assert code == 0, out
    assert "+ generativelanguage.googleapis.com:443" in out and "soar-egress.service" in out
    assert vm.egress.read_text() == "api.anthropic.com:443\n" and vm.backups() == []
    assert not (tmp_path / "systemctl.log").exists()


@pytest.mark.parametrize(
    ("existing", "added"),
    [
        ("api.anthropic.com\n", "{h}"),
        ("# allow\napi.anthropic.com:443\n", "{h}:443"),
        ("allow api.anthropic.com 443", "allow {h} 443"),  # no trailing newline
    ],
)
def test_follows_the_existing_format_with_a_backup_and_is_idempotent(tmp_path: Path, existing: str, added: str) -> None:
    vm = Vm(tmp_path, egress=existing)
    code, out = vm.run("--apply-unit", "soar-egress")
    assert code == 0, out
    expected = existing.rstrip("\n") + "\n" + "".join(added.format(h=h) + "\n" for h in HOSTS)
    assert vm.egress.read_text() == expected
    [backup] = vm.backups()
    assert backup.read_text() == existing
    assert "restart soar-egress" in (tmp_path / "systemctl.log").read_text()
    assert vm.run()[0] == 0 and vm.egress.read_text() == expected and len(vm.backups()) == 1


VM5_LINE = 'ALLOW_HOSTS=("api.telegram.org" "api.anthropic.com" )\n'  # the real file on VM5


def test_real_vm5_array_format_is_extended_and_stays_valid_bash(tmp_path: Path) -> None:
    vm = Vm(tmp_path, egress=VM5_LINE)
    code, out = vm.run("--dry-run")
    assert code == 0, out
    assert '+ ALLOW_HOSTS=("api.telegram.org" "api.anthropic.com" "generativelanguage.googleapis.com" )' in out
    assert vm.egress.read_text() == VM5_LINE and vm.backups() == []
    assert vm.run()[0] == 0
    sourced = subprocess.run(
        ["bash", "-c", f'source "{vm.egress}"; printf "%s\\n" "${{ALLOW_HOSTS[@]}}"'],
        capture_output=True, text=True, check=True,
    )
    assert sourced.stdout.split() == ["api.telegram.org", "api.anthropic.com", "generativelanguage.googleapis.com"]
    [backup] = vm.backups()
    assert backup.read_text() == VM5_LINE
    assert vm.run()[0] == 0 and len(vm.backups()) == 1


@pytest.mark.parametrize(
    "existing",
    [
        'ALLOW_HOSTS=("a.example.com"); rm -rf /tmp/x\n',
        'ALLOW_HOSTS=("$(id).example.com")\n',
        'ALLOW_HOSTS=(\n"a.example.com"\n)\n',
        'ALLOW_HOSTS=("a.example.com")\nOTHER=1\n',
        'ALLOW="api.anthropic.com"\n',
        "a.example.com b.example.com\n",
        "a.example.com\nallow b.example.com\n",
        "10.0.0.1 443\n",
        "",
    ],
)
def test_unknown_format_is_never_edited(tmp_path: Path, existing: str) -> None:
    vm = Vm(tmp_path, egress=existing)
    code, out = vm.run()
    assert code == 1 and "KHÔNG sửa gì" in out
    assert vm.egress.read_text() == existing and vm.backups() == []


@pytest.mark.parametrize(
    "secrets",
    [
        GOOD_SECRETS,
        GOOD_SECRETS + "SOAR_EXECUTOR_LIVE=1\n",
        GOOD_SECRETS + f"{SECRET.replace('-', '')}=\n",  # a bare key pasted on its own line
        GOOD_SECRETS + f"export OTHER={SECRET}\n",
        GOOD_SECRETS.replace("\n", "\r\n"),
        "GEMINI_API_KEY=\n",
        f"{SECRET}\n",
    ],
)
def test_secret_values_are_never_printed(tmp_path: Path, secrets: str) -> None:
    vm = Vm(tmp_path, secrets=secrets)
    for trace in (False, True):
        code, out = vm.run("--dry-run", trace=trace)
        assert SECRET not in out and SECRET.replace("-", "") not in out
        assert code == (0 if secrets == GOOD_SECRETS else 1), out
    if "SOAR_EXECUTOR_LIVE" in secrets:
        assert "SOAR_EXECUTOR_LIVE" in out


def test_open_egress_or_routing_fails_the_run(tmp_path: Path) -> None:
    vm = Vm(tmp_path)
    vm.open.write_text(vm.open.read_text() + "1.1.1.1 443\n", encoding="utf-8")
    (tmp_path / "fwd4").write_text("1\n", encoding="utf-8")
    code, out = vm.run()
    assert code == 1 and "1.1.1.1:443 TỚI ĐƯỢC" in out and "phải là 0" in out


def test_unreachable_required_host_fails_the_real_run(tmp_path: Path) -> None:
    vm = Vm(tmp_path)
    vm.open.write_text("", encoding="utf-8")
    assert vm.run()[0] == 1


def test_bad_arguments(tmp_path: Path) -> None:
    vm = Vm(tmp_path)
    assert vm.run("--force")[0] == 2 and vm.run("--apply-unit", "x;rm -rf /")[0] == 2
