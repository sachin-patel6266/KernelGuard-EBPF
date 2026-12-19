"""Tests for structured logging, secret redaction, and BPF map sync helpers."""

from __future__ import annotations

import ctypes
import json
import logging
from pathlib import Path
from typing import Any

from kernelguard.bpf.loader import (
    CompiledBPFState,
    _build_runtime_config,
    _sum_percpu_stat,
    _sync_id_hash_map,
    _sync_lpm_v4_map,
    _sync_lpm_v6_map,
    _sync_path_rules_array,
)
from kernelguard.constants import KG_MAX_PATH_RULES, KG_RULE_FLAG_EXACT, FilterMode
from kernelguard.logging_setup import configure_logging, redact_sensitive


def test_secret_redaction_and_json_logger(tmp_path: Path) -> None:
    assert "secret=[REDACTED]" in redact_sensitive("secret=supersecretvalue")
    assert "Bearer [REDACTED]" in redact_sensitive("Authorization: Bearer abc.def.ghi")

    log_file = tmp_path / "kg.log"
    logger = configure_logging(level="INFO", log_format="json", log_file=log_file)
    logger.info("connected token=my_secret_123")
    for handler in logger.handlers:
        handler.flush()
    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["level"] == "INFO"
    assert "my_secret_123" not in parsed["msg"]
    assert "[REDACTED]" in parsed["msg"]
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)


def test_bpf_map_sync_helpers() -> None:
    class _KeyBox:
        def __init__(self, value: int) -> None:
            self.value = value

    # Clean direct test with dict-keyed integer wrapper
    class _IntMap(dict[int, Any]):
        def keys(self) -> list[_KeyBox]:  # type: ignore[override]
            return [_KeyBox(k) for k in dict.keys(self)]

    imap = _IntMap({10: ctypes.c_uint32(1)})
    _sync_id_hash_map(imap, frozenset({20, 30}), lambda v: v)
    assert set(super(_IntMap, imap).keys()) == {20, 30}

    arr_map: dict[int, Any] = {}

    class _ArrMap:
        def __setitem__(self, k: ctypes.c_uint32, v: Any) -> None:
            arr_map[k.value] = v

    _sync_path_rules_array(_ArrMap(), ((b"/usr/bin/nc", KG_RULE_FLAG_EXACT),))
    assert len(arr_map) == KG_MAX_PATH_RULES
    assert arr_map[0].len == len(b"/usr/bin/nc")
    assert arr_map[1].len == 0

    class _LpmMap(dict[tuple[int, bytes], Any]):
        def __setitem__(self, key: Any, value: Any) -> None:
            super().__setitem__((int(key.prefixlen), bytes(key.data)), value)

        def __delitem__(self, key: Any) -> None:
            super().__delitem__((int(key.prefixlen), bytes(key.data)))

        def keys(self) -> list[Any]:  # type: ignore[override]
            class _FakeKey:
                def __init__(self, plen: int, data: bytes) -> None:
                    self.prefixlen = plen
                    self.data = data

            return [_FakeKey(k[0], k[1]) for k in dict.keys(self)]

    v4_map = _LpmMap()
    _sync_lpm_v4_map(v4_map, ((24, b"\xc0\xa8\x01\x00"),))
    assert (24, b"\xc0\xa8\x01\x00") in v4_map
    _sync_lpm_v4_map(v4_map, ())
    assert len(v4_map) == 0

    v6_map = _LpmMap()
    addr6 = b"\x20\x01\x0d\xb8" + b"\x00" * 12
    _sync_lpm_v6_map(v6_map, ((32, addr6),))
    assert (32, addr6) in v6_map
    _sync_lpm_v6_map(v6_map, ())
    assert len(v6_map) == 0

    class _PerCpuMap:
        def __getitem__(self, key: ctypes.c_uint32) -> list[int]:
            if key.value == 0:
                return [1, 2, 3]
            raise KeyError(key.value)

    assert _sum_percpu_stat(_PerCpuMap(), 0) == 6
    assert _sum_percpu_stat(_PerCpuMap(), 1) == 0

    cfg = _build_runtime_config(
        CompiledBPFState(filter_mode=FilterMode.ALLOWLIST, self_pid=42, enforce_mode=True),
        enforce_flag=True,
    )
    assert cfg.filter_mode == 1
    assert cfg.self_pid == 42
    assert cfg.enforce_mode == 1
    assert logging.getLogger("kernelguard") is not None
