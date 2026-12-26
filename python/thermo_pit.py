"""Zero-dependency Python Point-in-Time (PiT) runtime provenance tracker for `thermo-referee`.

Drop this single file into any Python/pandas/Polars backtest to record actual data
release/vintage timestamps and certify causal execution via `thermo-referee check - --json`.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PitSession:
    plan_id: str
    schema_version: str = "thermo-referee.plan.v1"
    nodes: list[dict[str, Any]] = field(default_factory=list)

    def add_source(
        self,
        node_id: str,
        *,
        event_time_utc: str,
        release_time_utc: str,
        receipt_time_utc: str | None = None,
        vintage_id: str | None = None,
        processing_latency_ms: int = 0,
        kind: str = "raw_observation",
    ) -> str:
        self.nodes.append(
            {
                "id": node_id,
                "kind": kind,
                "event_time_utc": event_time_utc,
                "release_time_utc": release_time_utc,
                "receipt_time_utc": receipt_time_utc or release_time_utc,
                "processing_latency_ms": processing_latency_ms,
                "vintage_id": vintage_id,
                "parents": [],
            }
        )
        return node_id

    def add_vintage(
        self,
        node_id: str,
        *,
        event_time_utc: str,
        release_time_utc: str,
        vintage_id: str,
        receipt_time_utc: str | None = None,
        processing_latency_ms: int = 0,
    ) -> str:
        return self.add_source(
            node_id,
            event_time_utc=event_time_utc,
            release_time_utc=release_time_utc,
            receipt_time_utc=receipt_time_utc,
            vintage_id=vintage_id,
            processing_latency_ms=processing_latency_ms,
            kind="vintage_revision",
        )

    def add_pretrained_model(
        self,
        node_id: str,
        *,
        pretraining_cutoff_utc: str | None,
        parents: list[str] | None = None,
        processing_latency_ms: int = 0,
    ) -> str:
        self.nodes.append(
            {
                "id": node_id,
                "kind": "pretrained_model",
                "opaque_pretraining_cutoff_utc": pretraining_cutoff_utc,
                "processing_latency_ms": processing_latency_ms,
                "parents": parents or [],
            }
        )
        return node_id

    def add_transform(
        self,
        node_id: str,
        *,
        parents: list[str],
        kind: str = "feature_transform",
        processing_latency_ms: int = 0,
    ) -> str:
        self.nodes.append(
            {
                "id": node_id,
                "kind": kind,
                "processing_latency_ms": processing_latency_ms,
                "parents": parents,
            }
        )
        return node_id

    def add_decision(
        self,
        node_id: str,
        *,
        parents: list[str],
        decision_cutoff_utc: str,
        processing_latency_ms: int = 0,
    ) -> str:
        self.nodes.append(
            {
                "id": node_id,
                "kind": "decision",
                "decision_cutoff_utc": decision_cutoff_utc,
                "processing_latency_ms": processing_latency_ms,
                "parents": parents,
            }
        )
        return node_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "plan_id": self.plan_id,
            "nodes": self.nodes,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def verify_with_referee(
        self, referee_cmd: list[str] | None = None
    ) -> tuple[int, dict[str, Any]]:
        """Pipe this DAG trace straight into `thermo-referee check - --json`."""
        cmd = referee_cmd or ["thermo-referee", "check", "-", "--json"]
        proc = subprocess.run(
            cmd,
            input=self.to_json(),
            text=True,
            capture_output=True,
            check=False,
        )
        payload = json.loads(proc.stdout) if proc.stdout.strip() else {"stderr": proc.stderr}
        return proc.returncode, payload
