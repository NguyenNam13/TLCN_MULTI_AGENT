#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_live_soc.py
Thin CLI launcher delegating live SOC health checks and service startup to `src.logic.live_soc_flow`.
"""

import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.logic.live_soc_flow import (  # noqa: E402
    check_system,
    launch_live_services,
    main,
    run_streamlit_dashboard,
    run_webhook_server,
)

__all__ = [
    "check_system",
    "run_webhook_server",
    "run_streamlit_dashboard",
    "launch_live_services",
    "main",
]

if __name__ == "__main__":
    sys.exit(main())
