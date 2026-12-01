#!/usr/bin/env python3
"""auditkit 命令行入口，支持 `python auditkit.py scan .`。"""
from __future__ import annotations

import sys

from auditkit.cli import main

if __name__ == "__main__":
    sys.exit(main())
