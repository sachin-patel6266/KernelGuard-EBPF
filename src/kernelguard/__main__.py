"""Module entrypoint enabling `python3 -m kernelguard`."""

from __future__ import annotations

import sys

from kernelguard.cli import main

if __name__ == "__main__":
    sys.exit(main())
