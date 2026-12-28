#!/usr/bin/env python3
"""
Aggregate runtime metrics from starkcreds-bench/results/runtime_parameterized.csv.

The script parses the tagged benchmark log, normalises the mixed time units,
and emits summary statistics per (validator, claim, blind, statement, disclose, phase)
combination. The output CSV is written next to the originals so it can feed an
ablation-study write-up directly.
"""

from __future__ import annotations

import argparse
import csv
import math
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Tuple


TIME_UNITS = (
    ("ms", 1e-3),
    ("µs", 1e-6),
    ("us", 1e-6),  # allow plain ascii micro symbol
    ("ns", 1e-9),
    ("s", 1.0),
)


def parse_duration(raw: str) -> float:
    """Return the duration expressed in seconds."""
    value = raw.strip()
    for unit, multiplier in TIME_UNITS:
        if value.endswith(unit):
            number_part = value[: -len(unit)].strip()
            return float(number_part) * multiplier
    raise ValueError(f"Unsupported time format: {raw}")


def summarise(values: Iterable[float]) -> Dict[str, float]:
    seq = list(values)
    count = len(seq)
    if count == 0:
        raise ValueError("Cannot summarise empty value set")
    mean = sum(seq) / count
    # Use population variance for single sample to avoid ZeroDivisionError.
    variance = (
        sum((v - mean) ** 2 for v in seq) / (count - 1) if count > 1 else 0.0
    )
    return {
        "samples": count,
        "mean": mean,
        "median": statistics.median(seq),
        "stddev": math.sqrt(variance),
        "p05": statistics.quantiles(seq, n=20)[0] if count >= 20 else min(seq),
        "p95": statistics.quantiles(seq, n=20)[-1] if count >= 20 else max(seq),
        "minimum": min(seq),
        "maximum": max(seq),
    }


def format_seconds_as_ms(seconds: float) -> float:
    return seconds * 1_000.0


def prepare_summary_rows(
    grouped: Dict[Tuple[str, ...], List[float]]
) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    for key, durations in sorted(grouped.items()):
        stats = summarise(durations)
        row = {
            "validator": key[0],
            "claim": key[1],
            "blind": key[2],
            "statement": key[3],
            "disclose": key[4],
            "phase": key[5],
            "samples": f"{stats['samples']}",
            "mean_ms": f"{format_seconds_as_ms(stats['mean']):.6f}",
            "median_ms": f"{format_seconds_as_ms(stats['median']):.6f}",
            "stddev_ms": f"{format_seconds_as_ms(stats['stddev']):.6f}",
            "p05_ms": f"{format_seconds_as_ms(stats['p05']):.6f}",
            "p95_ms": f"{format_seconds_as_ms(stats['p95']):.6f}",
            "min_ms": f"{format_seconds_as_ms(stats['minimum']):.6f}",
            "max_ms": f"{format_seconds_as_ms(stats['maximum']):.6f}",
        }
        rows.append(row)
    return rows


def analyse_runtime_log(
    input_csv: Path, output_csv: Path, verbose: bool = False
) -> None:
    grouped: Dict[Tuple[str, ...], List[float]] = defaultdict(list)

    with input_csv.open(newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            key = (
                row["validator"],
                row["claim"],
                row["blind"],
                row["statement"],
                row["disclose"],
                row["phase"],
            )
            grouped[key].append(parse_duration(row["execution time"]))

    if verbose:
        print(f"Loaded {sum(len(v) for v in grouped.values())} samples")
        print(f"Unique parameter combinations: {len(grouped)}")

    output_rows = prepare_summary_rows(grouped)
    fieldnames = [
        "validator",
        "claim",
        "blind",
        "statement",
        "disclose",
        "phase",
        "samples",
        "mean_ms",
        "median_ms",
        "stddev_ms",
        "p05_ms",
        "p95_ms",
        "min_ms",
        "max_ms",
    ]

    with output_csv.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(output_rows)

    if verbose:
        print(f"Wrote summary rows to {output_csv}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Summarise StarkCreds runtime benchmarks for ablation analysis."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("results/runtime_parameterized.csv"),
        help="Path to the detailed runtime CSV.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("results/runtime_parameterized_summary.csv"),
        help="Where to write the aggregated statistics.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print progress information.",
    )
    args = parser.parse_args()
    analyse_runtime_log(args.input, args.output, verbose=args.verbose)


if __name__ == "__main__":
    main()
