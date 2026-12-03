"""scripts/user_fix_egress.sh against a copy of the VM5 egress script, with id/dig/nft/systemctl mocked."""

from __future__ import annotations

import subprocess
from pathlib import Path

TELEGRAM, GROQ = ("api.telegram.org", "149.154.166.110"), ("api.groq.com", "104.18.2.1")
# the loop is the one on VM5; the nft rules are cut down to the set it fills
EGRESS_SH = """#!/usr/bin/env bash
set -euo pipefail
source {conf}   # defines ALLOW_HOSTS=(...)
ips=()
for h in "${{ALLOW_HOSTS[@]}}"; do
  while read -r ip; do [[ -n "$ip" ]] && ips+=("$ip"); done < <(dig +short A "$h" | grep -E '^[0-9.]+$')
done
set_elems=$(IFS=,; echo "${{ips[*]:-}}")
nft -f - <<NFT
elements = {{ $set_elems }}
NFT
"""


class Vm:
    def __init__(self, root: Path, unit_ok: bool = True) -> None:
        self.root, self.dns = root, root / "dns"
        bin_dir = root / "bin"
        bin_dir.mkdir()
        self.dns.mkdir()
        for host, ip in (TELEGRAM, GROQ):
            (self.dns / host).write_text(f"{ip}\n", encoding="utf-8")
        (root / "egress.conf").write_text(f'ALLOW_HOSTS=("{TELEGRAM[0]}" "{GROQ[0]}")\n', encoding="utf-8")
        self.target = root / "vm5-egress.sh"
        self.original = EGRESS_SH.format(conf=root / "egress.conf")
        self.target.write_text(self.original, encoding="utf-8")
        mocks = {
            "id": "echo 0",
            "dig": f'cat "{self.dns}/${{@: -1}}" 2>/dev/null || {{ echo ";; connection timed out"; exit 9; }}',
            "nft": f"cat > {root}/ruleset",
            "systemctl": f"bash {self.target}" if unit_ok else "exit 1",
        }
        for name, body in mocks.items():
            (bin_dir / name).write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
            (bin_dir / name).chmod(0o755)
        self.path = f"{bin_dir}:/usr/bin:/bin"
        source = Path("scripts/user_fix_egress.sh").read_text(encoding="utf-8")
        for old, new in (
            ("TARGET=/usr/local/sbin/vm5-egress.sh", f"TARGET={self.target}"),
            ("STATE=/var/lib/vm5-egress", f"STATE={root}/state"),
            ("export PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"export PATH={self.path}"),
        ):
            assert old in source
            source = source.replace(old, new)
        self.fix = root / "fix.sh"
        self.fix.write_text(source, encoding="utf-8")

    def run(self, *args: str) -> tuple[int, str]:
        p = subprocess.run(["bash", str(self.fix), *args], capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def refresh(self) -> str:
        """What the timer does: run the egress script, return the rules it loaded."""
        subprocess.run(["bash", str(self.target)], env={"PATH": self.path}, check=True, capture_output=True, timeout=60)
        return (self.root / "ruleset").read_text(encoding="utf-8")


def test_one_failed_lookup_no_longer_blocks_that_host(tmp_path: Path) -> None:
    vm = Vm(tmp_path)
    (vm.dns / TELEGRAM[0]).rename(vm.root / "gone")
    assert TELEGRAM[1] not in vm.refresh()  # the bug, on the unpatched script
    (vm.root / "gone").rename(vm.dns / TELEGRAM[0])

    code, out = vm.run()
    assert code == 0, out
    (vm.dns / TELEGRAM[0]).unlink()
    rules = vm.refresh()
    assert TELEGRAM[1] in rules and GROQ[1] in rules and "connection timed out" not in rules
    for host, _ in (TELEGRAM, GROQ):
        (vm.dns / host).unlink(missing_ok=True)
    assert TELEGRAM[1] in vm.refresh()  # even with DNS completely down

    code, out = vm.run()
    assert code == 0 and "đã được sửa từ trước" in out and len(list((tmp_path / "state").glob("*.bak-*"))) == 1


def test_dry_run_writes_nothing(tmp_path: Path) -> None:
    vm = Vm(tmp_path)
    code, out = vm.run("--dry-run")
    assert code == 0 and "DRY-RUN" in out and "mkdir -p" in out
    assert vm.target.read_text(encoding="utf-8") == vm.original and not (tmp_path / "state").exists()


def test_an_unknown_script_is_left_alone(tmp_path: Path) -> None:
    vm = Vm(tmp_path)
    changed = vm.original.replace("dig +short A", "getent hosts")
    vm.target.write_text(changed, encoding="utf-8")
    code, out = vm.run()
    assert code == 1 and "không sửa" in out and vm.target.read_text(encoding="utf-8") == changed


def test_a_run_that_caches_nothing_is_not_reported_as_fixed(tmp_path: Path) -> None:
    vm = Vm(tmp_path)  # e.g. DNS down right now, or a unit that may not write under /var/lib
    for host, _ in (TELEGRAM, GROQ):
        (vm.dns / host).unlink()
    code, out = vm.run()
    assert code == 1 and "chưa lưu được IP nào" in out and "[OK] đã sửa" not in out


def test_a_unit_that_fails_gets_the_old_script_back(tmp_path: Path) -> None:
    vm = Vm(tmp_path, unit_ok=False)
    code, out = vm.run()
    assert code == 1 and "trả lại bản cũ" in out and vm.target.read_text(encoding="utf-8") == vm.original
