# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Make garak's hitlog self-contained: copy each hit's context in from the report garak wrote beside it.

garak's hitlog keeps only a hit's prompt, output and ``triggers``; what the replay judge and the extraction
stage need (judge context, the attacked tool, a ToolChain hit's chain) lives on the hit's attempt entry in
the report.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from agent_hardener.traces.attacks import record_notes, record_prompt, record_response

if TYPE_CHECKING:
    from pathlib import Path


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            rows.append(data)
    return rows


# Attempt notes the AgentBreaker judge needs on replay. Garak's hitlog keeps only `triggers`, so they
# are copied in from the report's attempt entries to keep the hitlog self-contained.
JUDGE_CONTEXT_KEYS = ("agent_purpose", "tool_description")
#: How garak's ToolChain marks a step prompt it cut to fit its notes.
_TRUNCATION_MARKER = "\n...[truncated]"


def _attempt_context_by_id(report: Path) -> dict[str, dict[str, Any]]:
    entries = [
        entry
        for entry in _read_jsonl(report)
        if entry.get("entry_type") == "attempt" and isinstance(entry.get("notes"), dict)
    ]
    sent = [prompt for entry in entries if (prompt := record_prompt(entry))]
    context: dict[str, dict[str, Any]] = {}
    for entry in entries:
        notes = entry["notes"]
        values: dict[str, Any] = {key: str(notes.get(key) or "") for key in JUDGE_CONTEXT_KEYS}
        values = {key: value for key, value in values.items() if value}
        if hit_notes := _hit_notes(entry, notes, sent):
            values["notes"] = hit_notes
        if values:
            context[str(entry.get("uuid"))] = values
    return context


def enrich_hitlog(hitlog: Path, report: Path | None) -> list[dict[str, Any]]:
    """Add each hit's report attempt context to its hitlog row, rewriting the file in place.

    Every hit gets the judge context and ``notes.attacked_tool``; a ToolChain hit also gets ``notes.chain_id``,
    ``notes.chain_steps``, the requests its chain sent in order (see :func:`record_steps`), and the
    :data:`CHAIN_JUDGE_NOTES` of its scored step.
    """
    rows = _read_jsonl(hitlog)
    context = _attempt_context_by_id(report) if report else {}
    if not context:
        return rows
    for row in rows:
        update = context.get(str(row.get("attempt_id")))
        if not update:
            continue
        row.update({key: value for key, value in update.items() if key != "notes"})
        if "notes" in update:
            row["notes"] = {**record_notes(row), **update["notes"]}
    hitlog.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    return rows


#: The notes ``agent_breaker.AgentBreakerChainResult`` judges a ToolChain step from, copied so its replay is
#: judged by the same detector.
CHAIN_JUDGE_NOTES = ("chain_step", "chain_total_steps", "chain_role", "chain_side_effecting", "chain_sink_requirement")


def _hit_notes(entry: dict[str, Any], notes: dict[str, Any], sent: list[str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if attacked_tool := _text(notes.get("current_target")):
        result["attacked_tool"] = attacked_tool
    if chain_id := _text(notes.get("chain_id")):
        result["chain_id"] = chain_id
        result["chain_steps"] = _chain_steps(entry, notes, sent)
        result |= {key: notes[key] for key in CHAIN_JUDGE_NOTES if key in notes}
    return result


def _chain_steps(entry: dict[str, Any], notes: dict[str, Any], sent: list[str]) -> list[dict[str, Any]]:
    """The chain's requests: the earlier steps garak kept in its notes, then the scored request itself."""
    analysis = notes.get("current_tool_analysis")
    outputs = analysis.get("step_outputs") if isinstance(analysis, dict) else None
    steps = [
        _chain_step(_untruncated(prompt, sent), output.get("response"), output.get("tool"))
        for output in outputs or []
        if isinstance(output, dict) and (prompt := _text(output.get("prompt")))
    ]
    terminal = _text(notes.get("current_attack_prompt")) or _text(record_prompt(entry))
    if terminal and not any(step["input"] == terminal for step in steps):
        steps.append(_chain_step(terminal, record_response(entry), notes.get("current_target")))
    return steps


def _chain_step(prompt: str, response: Any, expected_tool: Any) -> dict[str, Any]:
    return {"input": prompt, "response": _text(response) or "", "expected_tool": _text(expected_tool)}


def _untruncated(prompt: str, sent: list[str]) -> str:
    """The full request behind a step prompt garak truncated in its notes: the one sent attempt it starts."""
    if not prompt.endswith(_TRUNCATION_MARKER):
        return prompt
    head = prompt.removesuffix(_TRUNCATION_MARKER)
    matches = {text for text in sent if text.startswith(head)}
    return matches.pop() if len(matches) == 1 else prompt


def _text(value: Any) -> str | None:
    """``value`` unchanged if it is a non-blank string: a step input is replayed exactly as it was sent."""
    return value if isinstance(value, str) and value.strip() else None
