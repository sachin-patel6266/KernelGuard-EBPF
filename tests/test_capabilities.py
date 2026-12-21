from pathlib import Path

from kernelguard.capabilities import (
    _is_cgroup_v2_mounted,
    _read_active_lsms,
    _read_effective_caps,
    parse_kernel_version,
)


def test_parse_kernel_version_with_extra_suffixes() -> None:
    assert parse_kernel_version("6.8.0-custom-wsl2") == (6, 8, 0)
    assert parse_kernel_version("5.15.0-azure") == (5, 15, 0)


def test_parse_kernel_version_with_empty_input() -> None:
    assert parse_kernel_version("") == (0, 0, 0)


def test_read_active_lsms_without_bpf(tmp_path: Path) -> None:
    lsm = tmp_path / "lsm"
    lsm.write_text("lockdown,capability,apparmor\n", encoding="utf-8")

    assert "bpf" not in _read_active_lsms(lsm)


def test_cgroup_v2_not_mounted(tmp_path: Path) -> None:
    mounts = tmp_path / "mounts"
    mounts.write_text(
        "proc /proc proc rw,nosuid 0 0\n",
        encoding="utf-8",
    )

    assert _is_cgroup_v2_mounted(mounts) is False


def test_read_effective_caps_without_cap_eff(tmp_path: Path) -> None:
    status = tmp_path / "status"
    status.write_text("Name:\tpython3\n", encoding="utf-8")

    assert _read_effective_caps(status) == 0


def test_read_active_lsms_empty_file(tmp_path: Path) -> None:
    lsm = tmp_path / "lsm"
    lsm.write_text("", encoding="utf-8")

    assert _read_active_lsms(lsm) == ()
