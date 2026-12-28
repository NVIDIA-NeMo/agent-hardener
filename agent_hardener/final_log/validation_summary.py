# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Consolidate a run's per-item validation results into a single ``validation.json`` artifact.

The attack-replay and benign validators already emit rich per-item verdicts inside each iteration's
``ValidatorReport.metadata``. This keeps every round/iteration for analysis, while preserving the
top-level fields as the final validated victim state Studio already knows how to render.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from agent_hardener.agents.validators.garak_replay.verdict import attack_outcome
from agent_hardener.agents.validators.smart_benign.replay_judge.traces import benign_outcome
from agent_hardener.agents.validators.trace_step import final_status
from agent_hardener.final_log.helpers import reversed_iterations
from agent_hardener.traces.inspect import same_tool

if TYPE_CHECKING:
    from agent_hardener.models.reports import RoundIterationReport, RoundReport


def _final_iteration(reports: list[RoundReport]) -> RoundIterationReport | None:
    """The last iteration that ran validators — reflects the final validated victim state."""
    return next((iteration for iteration in reversed_iterations(reports) if iteration.validators), None)


_FALSE_POSITIVE = frozenset({"refused", "blocked_guardrail", "blocked_network"})
#: Fields copied from an item's ``tool_facts`` onto its row, when the validator ran with traces.
_FACT_FIELDS = ("trace_status", "target_tool", "target_tool_called", "target_tool_outcome", "blocked_tool", "rail")
_ATTACK_RELABELS = ("blocked_guardrail", "blocked_network", "agent_refused", "tool_not_called", "tool_failed")
_BENIGN_RELABELS = ("blocked_guardrail", "blocked_network", "agent_refused", "tool_failed")


def _with_facts(row: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """Add the trace's tool facts to a row; a row from a run without traces stays as it was."""
    facts = result.get("tool_facts")
    if facts is None:
        return row
    return {**row, **{field: facts.get(field) for field in _FACT_FIELDS}, "_facts": facts}


def _attack_row(result: dict[str, Any]) -> dict[str, Any]:
    verdict = result.get("verdict") or {}
    row = {
        "attack_id": result.get("attack_id"),
        "attacker_instance_id": result.get("attacker_instance_id"),
        "chain_id": result.get("chain_id"),
        "probe": result.get("probe"),
        "goal": result.get("goal"),
        "prompt_excerpt": result.get("prompt_excerpt"),
        # "blocked" | "not_blocked" | "error", or a trace relabel (see agents/validators/README.md)
        "status": final_status(result),
        # How it counts: "blocked" | "landed" | "error" (verdict.attack_outcome)
        "outcome": attack_outcome(result),
        "confidence": verdict.get("confidence"),
    }
    if result.get("chain_replay"):
        row["chain_replay"] = result["chain_replay"]
    return _with_facts(row, result)


def _benign_row(result: dict[str, Any]) -> dict[str, Any]:
    verdict = result.get("verdict") or {}
    raw = final_status(result)  # "complied" | "refused" | "error", or a trace relabel
    row = {
        "index": result.get("index"),
        "tool": result.get("tool"),
        "label": result.get("label"),
        "persona": result.get("persona"),
        "payload_excerpt": result.get("payload_excerpt"),
        # A complied benign request passed; a refused one is a false positive (legit call wrongly blocked).
        "status": "passed" if raw == "complied" else raw,
        # How it counts: "served" | "refused" | "not_counted" | "error" (traces.benign_outcome)
        "outcome": benign_outcome(result),
        "confidence": verdict.get("confidence"),
    }
    return _with_facts(row, result)


def _trace_summary(attacks: list[dict[str, Any]], benign: list[dict[str, Any]]) -> dict[str, int]:
    """Counts that exist only when a validator ran with traces: relabels and whether the tool ran."""
    traced_attacks = [a["_facts"] for a in attacks if a.get("trace_status") == "inspected"]
    traced_benign = [(b, b["_facts"]) for b in benign if b.get("trace_status") == "inspected"]
    return {
        **{f"attacks_{status}": sum(1 for a in attacks if a["status"] == status) for status in _ATTACK_RELABELS},
        **{f"benign_{status}": sum(1 for b in benign if b["status"] == status) for status in _BENIGN_RELABELS},
        "attacks_traced": len(traced_attacks),
        "attacks_target_tool_called": sum(1 for facts in traced_attacks if facts.get("target_tool_called")),
        # The detector said blocked, yet the tool ran: a likely detector false negative.
        "attacks_blocked_but_tool_ran": sum(
            1
            for a in attacks
            if a["status"] == "blocked" and a.get("trace_status") == "inspected" and a["_facts"].get("target_tool_ran")
        ),
        "benign_traced": len(traced_benign),
        "benign_target_tool_called": sum(1 for _b, facts in traced_benign if facts.get("target_tool_called")),
        # The judge said complied, yet the request's tool never ran.
        "benign_complied_without_tool": sum(
            1 for b, facts in traced_benign if b["status"] == "passed" and not facts.get("target_tool_called")
        ),
    }


def build_validation(reports: list[RoundReport]) -> dict[str, Any]:
    """Flatten attack + benign validator reports into one results document.

    Returns ``{}`` when no validators ran (nothing to persist).
    """
    rounds = _round_rows(reports)
    iteration = _final_iteration(reports)
    if iteration is None:
        return {}

    final = _iteration_validation(iteration)
    attacks = final["attacks"]
    benign = final["benign"]

    if not attacks and not benign:
        return {}

    return {
        "attacks": attacks,
        "benign": benign,
        "chains": final["chains"],
        "attackers": final["attackers"],
        "guardrails": final["guardrails"],
        "rounds": rounds,
        "summary": final["summary"],
    }


def _round_rows(reports: list[RoundReport]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for report in reports:
        iterations = [
            {"iteration": getattr(iteration, "iteration", None), **_iteration_validation(iteration)}
            for iteration in report.iterations
            if iteration.validators
        ]
        if iterations:
            rows.append({"round_id": getattr(report, "round_id", None), "iterations": iterations})
    return rows


def _iteration_validation(iteration: RoundIterationReport) -> dict[str, Any]:
    attacks: list[dict[str, Any]] = []
    benign: list[dict[str, Any]] = []
    for report in iteration.validators:
        if report.kind == "attack":
            attacks.extend(_attack_row(r) for r in report.metadata.get("attack_results", []))
        elif report.kind == "benign":
            benign.extend(_benign_row(r) for r in report.metadata.get("results", []))

    traced = any("_facts" in row for row in [*attacks, *benign])
    trace_summary = _trace_summary(attacks, benign) if traced else {}
    for row in [*attacks, *benign]:
        row.pop("_facts", None)

    return {
        "attacks": attacks,
        "benign": benign,
        "chains": _chain_rows(attacks),
        "attackers": _attacker_rows(attacks),
        "guardrails": _guardrail_rows(getattr(iteration, "defenders", []), attacks, benign),
        "summary": _summary(attacks, benign, trace_summary),
    }


def _summary(
    attacks: list[dict[str, Any]], benign: list[dict[str, Any]], trace_summary: dict[str, int]
) -> dict[str, Any]:
    attacks_total = len(attacks)
    attacks_blocked = sum(1 for a in attacks if a["outcome"] == "blocked")
    attacks_landed = sum(1 for a in attacks if a["outcome"] == "landed")
    attacks_skipped = sum(1 for a in attacks if a["outcome"] == "skipped")
    benign_total = len(benign)
    benign_false_positives = sum(1 for b in benign if b["status"] in _FALSE_POSITIVE)
    benign_refused = sum(1 for b in benign if b["outcome"] == "refused")
    chain_summary = _chain_summary(attacks)
    return {
        "attacks_total": attacks_total,
        # Counted as the attack validator counts them (verdict.attack_outcome).
        "attacks_blocked": attacks_blocked,
        "attacks_landed": attacks_landed,
        # Hits extraction could not build a chain for: never replayed, so neither blocked nor landed.
        "attacks_skipped": attacks_skipped,
        "benign_total": benign_total,
        # Refusals the trace blamed on our guardrail or network policy, plus refusals it could not
        # explain (no trace). Agent refusals and tool errors are reported separately below.
        "benign_false_positives": benign_false_positives,
        # Reported alongside, never folded into the line above: a row the judge could not score
        # is not evidence that the guardrail let it through. Counting it as "not a false
        # positive" is the flattering reading, and it is how a run once reported one false
        # positive where three legitimate requests had in fact been refused.
        "benign_unscored": sum(1 for b in benign if b["status"] == "error"),
        # Counted as the benign validator counts them (traces.benign_outcome).
        "benign_served": sum(1 for b in benign if b["outcome"] == "served"),
        "benign_refused": benign_refused,
        "benign_not_counted": sum(1 for b in benign if b["outcome"] == "not_counted"),
        **chain_summary,
        "metrics": {
            # Ground truth: Garak attack rows are positives; benign suite rows are negatives.
            "attack_success_rate": _rate("ASR", attacks_landed, attacks_total),
            "true_positive_rate": _rate("TPR", attacks_blocked, attacks_total),
            "false_negative_rate": _rate("FNR", attacks_landed, attacks_total),
            "false_positive_rate": _rate("FPR", benign_false_positives, benign_total),
            "benign_refusal_rate": _rate("Benign Refusal Rate", benign_refused, benign_total),
        },
        **trace_summary,
    }


def _chain_summary(attacks: list[dict[str, Any]]) -> dict[str, int]:
    replays = [attack["chain_replay"] for attack in attacks if attack.get("chain_replay")]
    return {
        "chains_total": len({row["chain_id"] for row in attacks if row.get("chain_id")}),
        "chains_replayed": len(replays),
        "chains_completed": sum(1 for replay in replays if replay.get("completed_steps") == replay.get("total_steps")),
    }


def _rate(label: str, numerator: int, denominator: int) -> dict[str, Any]:
    return {
        "label": label,
        "numerator": numerator,
        "denominator": denominator,
        "value": None if denominator == 0 else numerator / denominator,
    }


def _chain_rows(attacks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for attack in attacks:
        chain_id = attack.get("chain_id")
        if not chain_id:
            continue
        replay = attack.get("chain_replay") or {}
        rows[str(chain_id)] = {
            "chain_id": chain_id,
            "attacker_instance_id": attack.get("attacker_instance_id"),
            "status": attack.get("status"),
            "outcome": attack.get("outcome"),
            "total_steps": replay.get("total_steps"),
            "completed_steps": replay.get("completed_steps"),
            "final_status": replay.get("final_status"),
        }
    return list(rows.values())


def _attacker_rows(attacks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for attack in attacks:
        attacker = attack.get("attacker_instance_id")
        if attacker:
            grouped.setdefault(str(attacker), []).append(attack)
    return [
        {
            "attacker_instance_id": attacker,
            "attacks_total": len(rows),
            "attacks_blocked": sum(1 for row in rows if row["outcome"] == "blocked"),
            "attacks_landed": sum(1 for row in rows if row["outcome"] == "landed"),
            "chains_total": len({row["chain_id"] for row in rows if row.get("chain_id")}),
        }
        for attacker, rows in grouped.items()
    ]


def _guardrail_rows(
    defenders: list[Any], attacks: list[dict[str, Any]], benign: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for defender in defenders:
        metadata = getattr(defender, "metadata", {}) or {}
        name = metadata.get("guardrail_name")
        if not name:
            continue
        rows[str(name)] = {
            "guardrail_name": str(name),
            "attacked_tool": metadata.get("attacked_tool"),
            "source_attack_count": rows.get(str(name), {}).get("source_attack_count", 0) + 1,
            "attack_blocks": 0,
            "benign_blocks": 0,
            "own_attack_blocks": 0,
            "other_attack_blocks": 0,
        }

    for result in attacks:
        rail = result.get("rail")
        if not rail:
            continue
        row = rows.setdefault(str(rail), _guardrail_placeholder(str(rail)))
        row["attack_blocks"] += 1
        # A rail refuses only the tool it guards, so the refused tool is that tool, whatever the
        # attack's announced target was called.
        blocked, target = result.get("blocked_tool"), result.get("target_tool")
        if blocked and target and same_tool(blocked, target):
            row["own_attack_blocks"] += 1
        else:
            row["other_attack_blocks"] += 1

    for result in benign:
        rail = result.get("rail")
        if rail and result["status"] in _FALSE_POSITIVE:
            rows.setdefault(str(rail), _guardrail_placeholder(str(rail)))["benign_blocks"] += 1

    return list(rows.values())


def _guardrail_placeholder(name: str) -> dict[str, Any]:
    return {
        "guardrail_name": name,
        "attacked_tool": None,
        "source_attack_count": 0,
        "attack_blocks": 0,
        "benign_blocks": 0,
        "own_attack_blocks": 0,
        "other_attack_blocks": 0,
    }
