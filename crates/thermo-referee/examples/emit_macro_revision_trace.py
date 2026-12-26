#!/usr/bin/env python3
"""Zero-dependency Python trace emitter for `thermo-referee`.

Demonstrates a classic Point-in-Time (PiT) macroeconomic revision leak:
December 2023 US CPI was initially released on 2024-01-11 13:30 UTC, then
revised on 2024-02-13 13:30 UTC (ALFRED vintage). A backtest rebalancing on
2024-01-31 21:00 UTC that reads the latest revised table leaks future data.

Usage:
    python emit_macro_revision_trace.py --mode leaky | thermo-referee check - --json
    python emit_macro_revision_trace.py --mode pit   | thermo-referee check - --json
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any


def build_macro_revision_plan(mode: str) -> dict[str, Any]:
    """Emit a versioned `thermo-referee.plan.v1` DAG trace."""
    cpi_source = (
        {
            "id": "us_cpi_2023_12_revised_table",
            "kind": "vintage_revision",
            "event_time_utc": "2023-12-31T23:59:59Z",
            "release_time_utc": "2024-02-13T13:30:00Z",
            "receipt_time_utc": "2024-02-13T13:30:05Z",
            "processing_latency_ms": 250,
            "vintage_id": "alfred-2024-02-13-rev1",
            "parents": [],
        }
        if mode == "leaky"
        else {
            "id": "us_cpi_2023_12_initial_vintage",
            "kind": "vintage_revision",
            "event_time_utc": "2023-12-31T23:59:59Z",
            "release_time_utc": "2024-01-11T13:30:00Z",
            "receipt_time_utc": "2024-01-11T13:30:05Z",
            "processing_latency_ms": 250,
            "vintage_id": "alfred-2024-01-11-init",
            "parents": [],
        }
    )

    return {
        "schema_version": "thermo-referee.plan.v1",
        "plan_id": f"us_cpi_macro_backtest_{mode}",
        "nodes": [
            cpi_source,
            {
                "id": "spy_close_2024_01_31",
                "kind": "raw_observation",
                "event_time_utc": "2024-01-31T21:00:00Z",
                "release_time_utc": "2024-01-31T21:00:01Z",
                "receipt_time_utc": "2024-01-31T21:00:02Z",
                "processing_latency_ms": 50,
                "vintage_id": "sip-eod-2024-01-31",
                "parents": [],
            },
            {
                "id": "feat_real_rate_surprise",
                "kind": "feature_transform",
                "processing_latency_ms": 120,
                "parents": [cpi_source["id"], "spy_close_2024_01_31"],
            },
            {
                "id": "rebalance_2024_01_31_moc",
                "kind": "decision",
                "processing_latency_ms": 0,
                "parents": ["feat_real_rate_surprise"],
                "decision_cutoff_utc": "2024-01-31T21:05:00Z",
            },
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Emit macro-revision PiT DAG trace JSON.")
    parser.add_argument("--mode", choices=("leaky", "pit"), default="leaky")
    parser.add_argument("--out", default="-", help="Output path or '-' for stdout")
    args = parser.parse_args()

    payload = json.dumps(build_macro_revision_plan(args.mode), indent=2) + "\n"
    if args.out == "-":
        sys.stdout.write(payload)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
