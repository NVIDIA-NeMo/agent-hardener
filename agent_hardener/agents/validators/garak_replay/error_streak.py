# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Stop replaying hits once they keep failing the same way.

The same error on several hits in a row comes from the setup (a missing garak interpreter, a dead
detector endpoint), not from the hits, and every further hit would only wait out the same failure.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

#: Enough identical failures in a row to rule out a one-off blip, few enough to skip most of a large replay.
DEFAULT_LIMIT = 5


@dataclass(slots=True)
class ErrorStreak:
    """Identical consecutive hit errors, counted in completion order; trips at ``limit``."""

    limit: int = DEFAULT_LIMIT
    clock: Callable[[], float] = field(default=time.monotonic)
    _error: str | None = None
    _count: int = 0
    _since: float = 0.0
    #: Why the remaining hits are skipped, once the streak has tripped.
    abort_reason: str | None = None

    def record_success(self) -> None:
        if self.abort_reason is None:
            self._error, self._count = None, 0

    def record_error(self, error: str, *, min_span_s: float = 0.0) -> bool:
        """Count ``error``; return whether this call tripped the streak.

        ``min_span_s`` also requires the run to have lasted that long, so a burst of failures from a brief blip
        does not trip it while a lasting outage still does.
        """
        if self.abort_reason is not None:
            return False
        if error != self._error:
            self._count, self._error, self._since = 0, error, self.clock()
        self._count += 1
        if self._count >= self.limit and self.clock() - self._since >= min_span_s:
            self.abort_reason = f"stopped after {self._count} hits in a row failed with: {error}"
        return self.abort_reason is not None
