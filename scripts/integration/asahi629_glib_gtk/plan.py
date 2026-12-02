#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""GTK display entry for the reviewed Asahi629 owner."""

from pathlib import Path
from runpy import run_path

run_path(str(Path(__file__).resolve().with_name("adapt.py")))["run"]('service_owner_plan.py', globals())
