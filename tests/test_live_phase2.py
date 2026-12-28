"""Live-only Linux Phase 2 probes; skipped when WSL/native prerequisites are absent."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess

import pytest

from kernelguard.capabilities import probe_capabilities


@pytest.mark.linux_live
def test_linux_loopback_tcp_ipv4_and_ipv6_sockets() -> None:
    caps = probe_capabilities()
    if not caps.can_monitor:
        pytest.skip(f"Linux monitoring prerequisites unavailable: {'; '.join(caps.issues)}")

    listener4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        listener4.bind(("127.0.0.1", 0))
        listener4.listen(1)
        listener6.bind(("::1", 0))
        listener6.listen(1)

        client4 = socket.create_connection(("127.0.0.1", listener4.getsockname()[1]), timeout=1)
        client6 = socket.create_connection(("::1", listener6.getsockname()[1]), timeout=1)
        client4.close()
        client6.close()
    finally:
        listener4.close()
        listener6.close()


@pytest.mark.linux_live
def test_harmless_child_exec_probe() -> None:
    if os.name != "posix" or shutil.which("/bin/true") is None:
        pytest.skip("Requires a POSIX system with /bin/true")
    subprocess.run(["/bin/true"], check=True)
