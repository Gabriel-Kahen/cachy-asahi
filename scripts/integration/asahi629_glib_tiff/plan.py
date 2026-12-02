#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""TIFF-only entry for the pinned Asahi629 service owner implementation."""

from pathlib import Path
from runpy import run_path

run_path(str(Path(__file__).resolve().with_name("adapt.py")))["run"]("service_owner_plan.py", globals())
