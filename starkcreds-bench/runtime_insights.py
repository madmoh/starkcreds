#!/usr/bin/env python3
"""
Derive high-level runtime insights for the anoncreds parameter sweep.

This script condenses the per-phase summaries into a handful of key figures:
    * baseline end-to-end latency for the default configuration,
    * isolated impact of toggling each factor (validator, claim type, blinding,
      statement, disclosure) while keeping others at baseline,
    * per-phase contribution percentages for the baseline.

Use it to lift ready-to-quote values for an ablation-study section.
"""
from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, Tuple

SummaryKey = Tuple[str, str, str, str, str]
PhaseMap = Dict[str, float]

SUMMARY_PATH = Path("results/runtime_parameterized_summary.csv")
BASELINE = ("0", "0", "0", "0", "0")
PHASE_ORDER = ["1", "2A", "2B1", "2B2", "2B3", "3", "4", "5", "6"]

FACTOR_LABELS = {
    "validator": {
        "0": "no validator",
        "1": "length validator",
        "2": "range validator",
        "3": "any-of validator",
    },
    "claim": {
        "0": "revocation only",
        "1": "revocation + number",
        "2": "revocation + enumeration",
        "3": "revocation + hashed",
        "4": "revocation + scalar",
    },
    "blind": {
        "0": "unblinded",
        "1": "blinded (last claim)",
    },
    "statement": {
        "0": "signature statement",
        "1": "commitment statement",
        "2": "range statement",
        "3": "revocation statement",
        "4": "verifiable-encryption statement",
        "5": "verifiable-encryption-decrypt statement",
        "6": "membership statement",
    },
    "disclose": {
        "0": "no disclosure",
        "1": "selective disclosure",
    },
}

PHASE_LABELS = {
    "1": "issuer defines schema",
    "2A": "issuer signs credential",
    "2B1": "holder prepares blind request",
    "2B2": "issuer blind signs credential",
    "2B3": "holder unblinds credential",
    "3": "holder prepares membership artefacts",
    "4": "verifier defines presentation schema",
    "5": "holder builds presentation",
    "6": "verifier checks presentation",
}


def load_phase_means(path: Path) -> Dict[SummaryKey, PhaseMap]:
    configurations: Dict[SummaryKey, PhaseMap] = defaultdict(dict)
    with path.open() as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            key = (
                row["validator"],
                row["claim"],
                row["blind"],
                row["statement"],
                row["disclose"],
            )
            configurations[key][row["phase"]] = float(row["mean_ms"])
    return configurations


def total_runtime_ms(phases: PhaseMap) -> float:
    return sum(phases.values())


def format_ms(value: float) -> str:
    return f"{value:.3f}"


def factor_label(name: str, key: SummaryKey) -> str:
    mapping = FACTOR_LABELS[name]
    index = ["validator", "claim", "blind", "statement", "disclose"].index(name)
    return mapping.get(key[index], key[index])


def phase_label(phase: str) -> str:
    return PHASE_LABELS.get(phase, phase)


def baseline_breakdown(phases: PhaseMap) -> None:
    total = total_runtime_ms(phases)
    base_desc = ", ".join(
        f"{name}={factor_label(name, BASELINE)}"
        for name in ["validator", "claim", "blind", "statement", "disclose"]
    )
    print(f"Baseline ({base_desc})")
    print(f"  Total mean runtime: {format_ms(total)} ms")
    for phase in PHASE_ORDER:
        if phase in phases:
            share = phases[phase] / total * 100
            print(
                f"    {phase_label(phase)}: {format_ms(phases[phase])} ms "
                f"({share:.1f}%)"
            )
    print()


def compare_factor(
    configurations: Dict[SummaryKey, PhaseMap],
    factor_index: int,
    candidates: Iterable[str],
    label: str,
    baseline_key: SummaryKey,
) -> None:
    base_total = total_runtime_ms(configurations[baseline_key])
    print(f"{label.capitalize()} impact (others at baseline):")
    for candidate in candidates:
        if candidate == baseline_key[factor_index]:
            continue
        key = list(baseline_key)
        key[factor_index] = candidate
        key_tuple = tuple(key)
        if key_tuple not in configurations:
            print(f"  - {label}={candidate}: no data")
            continue
        total = total_runtime_ms(configurations[key_tuple])
        delta = total - base_total
        delta_pct = delta / base_total * 100
        desc = FACTOR_LABELS[label].get(candidate, candidate)
        print(
            f"  - {label}={candidate}: {format_ms(total)} ms "
            f"({desc}; Δ {format_ms(delta)} ms, {delta_pct:+.1f}%)"
        )
    print()


def main() -> None:
    configurations = load_phase_means(SUMMARY_PATH)
    if BASELINE not in configurations:
        raise SystemExit("Baseline configuration not found in summary file.")

    baseline_breakdown(configurations[BASELINE])

    compare_factor(
        configurations,
        factor_index=0,
        candidates=["1", "3"],
        label="validator",
        baseline_key=BASELINE,
    )
    compare_factor(
        configurations,
        factor_index=1,
        candidates=["1", "2", "3", "4"],
        label="claim",
        baseline_key=BASELINE,
    )
    compare_factor(
        configurations,
        factor_index=2,
        candidates=["1"],
        label="blind",
        baseline_key=BASELINE,
    )
    compare_factor(
        configurations,
        factor_index=3,
        candidates=["1", "2", "3", "4", "5", "6"],
        label="statement",
        baseline_key=BASELINE,
    )
    compare_factor(
        configurations,
        factor_index=4,
        candidates=["1"],
        label="disclose",
        baseline_key=BASELINE,
    )


if __name__ == "__main__":
    main()
