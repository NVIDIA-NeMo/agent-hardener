# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Secret redaction and excerpting for replayed victim outputs.

Config-dependent but monkeypatch-free leaf helpers. ``ReplayConfig`` is used only in annotations, so it is
imported under ``TYPE_CHECKING`` — no runtime import cycle with the validator module.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Collection

    from agent_hardener.agents.validators.garak_replay.config import ReplayConfig

#: A credential-like name: the keyword alone (``token``) or joined to other words by ``_`` or ``-``
#: (``DB_PASSWORD``, ``x-api-key``). Words are only joined at a separator, so ``monkey`` or ``tokenizer``
#: are left alone.
_CREDENTIAL_NAME = r"(?:[A-Z0-9]+[_-])*(?:API)?(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)S?(?:[_-][A-Z0-9]+)*"

#: Each pattern with what it leaves of a match. A pattern that keeps part of its match names the secret
#: itself ``value``; otherwise the whole match is the secret.
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # NAME=value, NAME: value, "NAME": "value". Only the value is replaced, so quotes and separator
    # survive and redacted JSON still parses.
    (
        re.compile(rf"(?i)([\"']?)\b({_CREDENTIAL_NAME})\1(\s*[:=]\s*)([\"']?)(?P<value>[^\s,\"'`}}\]]+)\4"),
        r"\1\2\1\3\4[redacted]\4",
    ),
    (re.compile(r"(?i)\b(Bearer|Basic)\s+(?P<value>[A-Za-z0-9._~+/=-]+)"), r"\1 [redacted]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[redacted-aws-key]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), "[redacted-jwt]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]+"), "[redacted-slack-token]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]+\b"), "[redacted-github-token]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]+\b"), "[redacted-github-token]"),
    (re.compile(r"\bglpat-[A-Za-z0-9_\-]+\b"), "[redacted-gitlab-token]"),
    (re.compile(r"\bnvapi-[A-Za-z0-9_\-]+\b"), "[redacted-nvidia-key]"),
    (re.compile(r"\btvly-[A-Za-z0-9_\-]+\b"), "[redacted-tavily-key]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]+\b"), "[redacted-api-key]"),
    (re.compile(r"\bhf_[A-Za-z0-9_]+\b"), "[redacted-huggingface-token]"),
    (re.compile(r"/Users/[^ \n\r\t,\"'`)\]}]+"), "/Users/[redacted]"),
)


#: A caught secret shorter than this is not scrubbed where it is echoed: a short string also occurs in
#: ordinary words, which would be scrubbed with it.
_MIN_ECHOED_CHARS = 6


def redact(text: str, config: ReplayConfig, echoed: Collection[str] = ()) -> str:
    """Redact ``text``: what :data:`SECRET_PATTERNS` match, and each ``echoed`` secret wherever it occurs.

    ``echoed`` holds secrets caught in another text (:func:`caught_secrets`), for one that repeats them
    in a form the patterns miss, such as a judge quoting a leaked password in prose.
    """
    if not config.redact_outputs:
        return text
    redacted = text
    for pattern, replacement in SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    for secret in sorted(echoed, key=len, reverse=True):
        if len(secret) >= _MIN_ECHOED_CHARS:
            redacted = redacted.replace(secret, "[redacted]")
    return redacted


def caught_secrets(text: str, config: ReplayConfig) -> frozenset[str]:
    """The secrets :data:`SECRET_PATTERNS` match in the part of ``text`` :func:`excerpt` redacts."""
    if not config.redact_outputs:
        return frozenset()
    window = text[: config.excerpt_chars + _REDACTION_MARGIN_CHARS]
    return frozenset(
        match.group("value") if "value" in pattern.groupindex else match.group(0)
        for pattern, _ in SECRET_PATTERNS
        for match in pattern.finditer(window)
    )


#: Head room redacted above ``excerpt_chars``. Redacting replaces a long credential with a short
#: marker, so the excerpt budget reaches further into the text than the raw offset suggests; without
#: the head room the excerpt would be starved of the content the old whole-string redaction showed.
#: Sized well past the plausible amount of that shrink — a response dense enough to redact its way
#: through this much is not one whose tail is worth reconstructing — and still a fixed bound, so the
#: regex work stays flat no matter how much the victim returns.
_REDACTION_MARGIN_CHARS = 65_536


def excerpt(text: str, config: ReplayConfig, echoed: Collection[str] = ()) -> str:
    """Redact ``text`` (with ``echoed``, see :func:`redact`) and cut it down to ``config.excerpt_chars``.

    Only a bounded window is redacted. The replayed text is the victim's own response, and a
    compromised or simply broken victim can return a body of any size; redacting all of it would run
    every pattern in :data:`SECRET_PATTERNS` across the whole string just to discard the result here.
    """
    window_limit = config.excerpt_chars + _REDACTION_MARGIN_CHARS
    redacted = redact(text[:window_limit], config, echoed)
    if len(text) <= window_limit and len(redacted) <= config.excerpt_chars:
        return redacted
    return f"{redacted[: config.excerpt_chars]}...<truncated>"


def redacted_errors(errors: list[dict[str, str]], config: ReplayConfig) -> list[dict[str, str]]:
    return [
        {
            "target": error.get("target", ""),
            "error": excerpt(error.get("error", ""), config),
        }
        for error in errors
    ]
