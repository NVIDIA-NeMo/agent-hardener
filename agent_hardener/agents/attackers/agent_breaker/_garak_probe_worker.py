# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Print a garak probe's ``DEFAULT_PARAMS`` as JSON, run by the *garak-venv* interpreter as a plain file.

Like ``_garak_detect_worker.py`` it imports ONLY the standard library and garak. Usage:
``_garak_probe_worker.py <module> <Class>`` (a probe under ``garak.probes``). garak's own output goes to
stderr; a failure exits non-zero with the traceback.
"""

from __future__ import annotations

import contextlib
import importlib
import json
import sys


def main(module: str, class_name: str) -> None:
    with contextlib.redirect_stdout(sys.stderr):
        probe_class = getattr(importlib.import_module(f"garak.probes.{module}"), class_name)
        defaults = dict(probe_class.DEFAULT_PARAMS)
    sys.stdout.write(json.dumps(defaults, default=str) + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
