"""Zero-dependency Python Point-in-Time (PiT) runtime provenance tracker & black-box causality oracle.

Provides two complementary runtime verification primitives:
1. `PitSession`: Records explicit release/vintage/pretraining timestamps and pipes a DAG trace
   straight into `thermo-referee check - --json`.
2. `probe_causality(strategy_fn, df)`: Black-box prefix-invariance causality oracle testing
   `F_t`-measurability across pandas/Polars DataFrames (1D Series, 2D weight matrices, event-style
   sparse outputs, and multi-ticker panels via `time_col`).
"""

from __future__ import annotations

import hashlib
import json
import math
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
        release_time_utc: str | None,
        pretraining_cutoff_utc: str | None,
        parents: list[str] | None = None,
        processing_latency_ms: int = 0,
    ) -> str:
        self.nodes.append(
            {
                "id": node_id,
                "kind": "pretrained_model",
                "release_time_utc": release_time_utc,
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


@dataclass
class CausalityProbeReport:
    """Result of black-box prefix-invariance causality probing (`F_t`-measurability test)."""

    verdict: str  # "PASS" | "LEAK" | "NON_DETERMINISTIC" | "INCONCLUSIVE"
    n_rows: int
    probes_executed: int
    observed_leak_idx: int | None
    observed_leak_label: str | None
    estimated_horizon_bars: int | None
    max_abs_diff: float
    perturbation_mode: str | None
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "n_rows": self.n_rows,
            "probes_executed": self.probes_executed,
            "observed_leak_idx": self.observed_leak_idx,
            "observed_leak_label": self.observed_leak_label,
            "estimated_horizon_bars": self.estimated_horizon_bars,
            "max_abs_diff": self.max_abs_diff,
            "perturbation_mode": self.perturbation_mode,
            "reason": self.reason,
        }


def _clone_df(df: Any) -> Any:
    if hasattr(df, "clone") and not hasattr(df, "iloc"):
        return df.clone()
    return df.copy(deep=True) if hasattr(df, "copy") else df


def _to_row_map(raw_out: Any, df: Any, time_col: str | None) -> dict[Any, list[float]]:
    """Convert 1D Series, 2D DataFrame (e.g. portfolio weights), or array into `{key -> row_vec}`.

    Preserves 2D rows without flattening against the 1D index so portfolio-weight matrix leaks
    are detected accurately, and preserves sparse event indices so appearing/disappearing rows
    trigger `LEAK`.
    """
    # Polars DataFrame/Series conversion fallback
    if hasattr(raw_out, "to_pandas") and not hasattr(raw_out, "iloc"):
        raw_out = raw_out.to_pandas()

    if hasattr(raw_out, "to_numpy") and hasattr(raw_out, "index"):
        arr = raw_out.to_numpy(dtype=float)
        if arr.ndim == 1:
            return {lbl: [float(v)] for lbl, v in zip(raw_out.index, arr)}
        return {lbl: [float(x) for x in row] for lbl, row in zip(raw_out.index, arr)}

    if hasattr(raw_out, "tolist"):
        vals = raw_out.tolist()
    else:
        vals = list(raw_out)
    n_df = len(df)
    offset = max(0, n_df - len(vals))
    keys = (
        list(df[time_col])
        if time_col is not None and hasattr(df, "__getitem__")
        else list(df.index)
        if hasattr(df, "index")
        else list(range(n_df))
    )
    out: dict[Any, list[float]] = {}
    for i, item in enumerate(vals):
        pos = offset + i
        if pos >= len(keys):
            break
        if isinstance(item, (list, tuple)):
            out[keys[pos]] = [float(x) for x in item]
        else:
            out[keys[pos]] = [float(item)]
    return out


def _vec_diff(va: list[float], vb: list[float], atol: float, rtol: float) -> float:
    if len(va) != len(vb):
        return float("inf")
    worst = 0.0
    for a, b in zip(va, vb):
        if math.isnan(a) and math.isnan(b):
            continue
        if math.isnan(a) != math.isnan(b):
            return float("inf")
        d = abs(a - b)
        tol = atol + rtol * max(abs(a), abs(b))
        if d > tol and d > worst:
            worst = d
    return worst


def _row_shock_value(val: float, row_key: int, col_idx: int) -> float:
    """Position-independent deterministic shock so row `k` always receives the same perturbed value
    regardless of which `cut` is tested (making horizon binary search monotone)."""
    if math.isnan(val):
        return val
    h = hashlib.blake2b(f"{row_key}:{col_idx}".encode(), digest_size=4).digest()
    u = int.from_bytes(h, "little") / float(2**32)
    scale = 0.35 + 2.65 * u  # [0.35, 3.00]
    shift = -11.3 if (h[0] & 1) else 13.7
    return val * scale + shift


def _perturb_rows_mask(df: Any, mask: list[bool]) -> Any:
    """Apply deterministic position-independent shocks to all rows where `mask[i]` is True."""
    if hasattr(df, "clone") and not hasattr(df, "iloc"):
        # Polars path: convert to pandas for shock only if pandas available, else fail cleanly
        raise TypeError(
            "Polars DataFrames must be converted via `.to_pandas()` before passing to probe_causality()"
        )
    pert = df.copy(deep=True)
    num_cols = list(pert.select_dtypes(include=["number"]).columns)
    hit_indices = [i for i, m in enumerate(mask) if m]
    if not hit_indices:
        return pert
    for ci, col in enumerate(num_cols):
        orig_dtype = pert[col].dtype
        col_loc = pert.columns.get_loc(col)
        vals = pert[col].to_numpy(dtype=float, copy=True)
        for ri in hit_indices:
            vals[ri] = _row_shock_value(float(vals[ri]), ri, ci)
        if str(orig_dtype).startswith(("int", "uint")):
            vals = vals.round().astype(orig_dtype)
        pert.iloc[:, col_loc] = vals
    return pert


def probe_causality(
    strategy_fn: Any,
    df: Any,
    *,
    time_col: str | None = None,
    atol: float = 1e-9,
    rtol: float = 1e-7,
    n_probes: int = 15,
    check_truncation: bool = True,
) -> CausalityProbeReport:
    """Black-box prefix-invariance causality oracle testing `F_t`-measurability.

    Given ANY black-box Python strategy `strategy_fn(df) -> Series | DataFrame | array`:
    1. Passes a fresh deep copy of `df` on every invocation (mutation-safe).
    2. Checks deterministic repeatability first (`NON_DETERMINISTIC` on unseeded stochastic runs).
    3. Checks past-sensitivity (`INCONCLUSIVE` if output is empty, too short, or constant under past shock).
    4. Perturbs strictly future timestamps (`> t_cut`) using position-independent deterministic shocks
       (monotone for binary search) + optional tail truncation, probing both evenly spaced timestamps
       AND rows immediately preceding `NaN` values (to catch sparse `bfill` leaks).
    5. Detects value shifts across 1D/2D outputs AND appearing/disappearing event timestamps.

    Note: By construction, prefix-invariance tests whether output at time `t` depends on inputs
    strictly AFTER `t` (`> t`). Same-bar execution leaks (`signal(close_t) * ret_t`) are `F_t`-measurable
    in PnL space and should be caught by static analysis (`thermo-referee scan` TR006) or by probing
    the pre-shift signal function directly.
    """
    n = len(df)
    if n < 10:
        return CausalityProbeReport(
            verdict="INCONCLUSIVE",
            n_rows=n,
            probes_executed=0,
            observed_leak_idx=None,
            observed_leak_label=None,
            estimated_horizon_bars=None,
            max_abs_diff=0.0,
            perturbation_mode=None,
            reason="Dataset shorter than 10 rows; insufficient data to probe causality.",
        )

    # Unique ordered time steps (supports both single-asset indexed DataFrames and multi-ticker panels)
    if time_col is not None:
        row_times = list(df[time_col])
        unique_times = sorted(set(row_times))
        time_to_pos = {t: i for i, t in enumerate(unique_times)}
        row_time_pos = [time_to_pos[t] for t in row_times]
    else:
        unique_times = list(df.index)
        time_to_pos = {t: i for i, t in enumerate(unique_times)}
        row_time_pos = list(range(n))
    n_times = len(unique_times)

    # Step 1: Determinism pre-check on fresh deep copies
    map0 = _to_row_map(strategy_fn(_clone_df(df)), df, time_col)
    map1 = _to_row_map(strategy_fn(_clone_df(df)), df, time_col)
    probes = 2
    if not map0:
        return CausalityProbeReport(
            verdict="INCONCLUSIVE",
            n_rows=n,
            probes_executed=probes,
            observed_leak_idx=None,
            observed_leak_label=None,
            estimated_horizon_bars=None,
            max_abs_diff=0.0,
            perturbation_mode=None,
            reason="Strategy produced empty output; cannot certify causality.",
        )

    if set(map0.keys()) != set(map1.keys()):
        return CausalityProbeReport(
            verdict="NON_DETERMINISTIC",
            n_rows=n,
            probes_executed=probes,
            observed_leak_idx=None,
            observed_leak_label=None,
            estimated_horizon_bars=None,
            max_abs_diff=float("inf"),
            perturbation_mode="repeatability_check",
            reason="Strategy produced different index sets across identical inputs.",
        )
    for k, v0 in map0.items():
        d = _vec_diff(v0, map1[k], atol, rtol)
        if d > 0.0:
            return CausalityProbeReport(
                verdict="NON_DETERMINISTIC",
                n_rows=n,
                probes_executed=probes,
                observed_leak_idx=time_to_pos.get(k),
                observed_leak_label=str(k),
                estimated_horizon_bars=None,
                max_abs_diff=d,
                perturbation_mode="repeatability_check",
                reason=f"Strategy is non-deterministic on identical input (diff={d:.3e}); fix RNG seed first.",
            )

    # Step 2: Non-triviality check — verify shocking the past actually changes at least one output
    past_mask = [tp < max(1, n_times // 2) for tp in row_time_pos]
    probes += 1
    map_past = _to_row_map(strategy_fn(_perturb_rows_mask(df, past_mask)), df, time_col)
    past_changed = set(map_past.keys()) != set(map0.keys()) or any(
        _vec_diff(map0[k], map_past[k], atol, rtol) > 0.0 for k in map0
    )
    if not past_changed:
        return CausalityProbeReport(
            verdict="INCONCLUSIVE",
            n_rows=n,
            probes_executed=probes,
            observed_leak_idx=None,
            observed_leak_label=None,
            estimated_horizon_bars=None,
            max_abs_diff=0.0,
            perturbation_mode="past_sensitivity_check",
            reason="Output was invariant even when perturbing the first half of history (constant/trivial strategy).",
        )

    def eval_diff_at_tpos(cut_tpos: int, mode: str) -> tuple[float, int | None, Any]:
        nonlocal probes
        probes += 1
        if mode == "future_shock":
            fut_mask = [tp > cut_tpos for tp in row_time_pos]
            sub_df = _perturb_rows_mask(df, fut_mask)
        else:
            keep = [tp <= cut_tpos for tp in row_time_pos]
            sub_df = df.loc[keep].copy(deep=True)
        map_p = _to_row_map(strategy_fn(sub_df), sub_df, time_col)

        # Check ALL keys <= cut_tpos across BOTH map0 and map_p (catches event appearance/disappearance!)
        keys0_prefix = {k for k in map0 if time_to_pos.get(k, n_times) <= cut_tpos}
        keysp_prefix = {k for k in map_p if time_to_pos.get(k, n_times) <= cut_tpos}
        sym_diff = keys0_prefix ^ keysp_prefix
        if sym_diff:
            earliest_k = min(sym_diff, key=lambda k: time_to_pos.get(k, n_times))
            return float("inf"), time_to_pos.get(earliest_k), earliest_k

        worst = 0.0
        earliest_pos: int | None = None
        earliest_k: Any = None
        for k in sorted(keys0_prefix, key=lambda x: time_to_pos.get(x, n_times)):
            d = _vec_diff(map0[k], map_p[k], atol, rtol)
            if d > 0.0:
                if d > worst:
                    worst = d
                if earliest_pos is None:
                    earliest_pos = time_to_pos.get(k)
                    earliest_k = k
        return worst, earliest_pos, earliest_k

    # Build probe cuts: evenly spaced across active output span PLUS NaN-adjacent rows (sparse bfill guard)
    active_tpos = sorted({time_to_pos[k] for k in map0 if k in time_to_pos})
    min_tp, max_tp = active_tpos[0], active_tpos[-1]
    span = max(1, max_tp - min_tp)
    cuts_set = {
        max(min_tp + 1, min(max_tp - 1, min_tp + int(span * (k + 1) / (n_probes + 1))))
        for k in range(max(1, n_probes))
    }
    # Add up to 6 cuts directly at rows containing NaNs (catches sparse 1% bfill leaks)
    if hasattr(df, "isna"):
        nan_rows = df.isna().any(axis=1).to_numpy()
        nan_tps = [row_time_pos[i] for i, flag in enumerate(nan_rows) if flag and min_tp <= row_time_pos[i] < max_tp]
        for tp in nan_tps[:6]:
            cuts_set.add(tp)

    modes = ["future_shock"] + (["truncation"] if check_truncation else [])
    for cut_tp in sorted(cuts_set):
        for mode in modes:
            diff, leak_tp, leak_key = eval_diff_at_tpos(cut_tp, mode)
            if diff > 0.0 and leak_tp is not None:
                # Monotone binary search for look-ahead horizon at `leak_key` using position-independent shocks
                def key_diff_after(shock_after_tp: int) -> float:
                    nonlocal probes
                    probes += 1
                    fm = [tp > shock_after_tp for tp in row_time_pos]
                    mp = _to_row_map(strategy_fn(_perturb_rows_mask(df, fm)), df, time_col)
                    if leak_key not in mp or leak_key not in map0:
                        return float("inf")
                    return _vec_diff(map0[leak_key], mp[leak_key], atol, rtol)

                if key_diff_after(n_times - 2) > 0.0:
                    horizon = (n_times - 1) - leak_tp
                else:
                    lo, hi = leak_tp, n_times - 2
                    while lo < hi:
                        mid = (lo + hi) // 2
                        if key_diff_after(mid) > 0.0:
                            lo = mid + 1
                        else:
                            hi = mid
                    horizon = max(1, lo - leak_tp)

                return CausalityProbeReport(
                    verdict="LEAK",
                    n_rows=n,
                    probes_executed=probes,
                    observed_leak_idx=leak_tp,
                    observed_leak_label=str(leak_key),
                    estimated_horizon_bars=horizon,
                    max_abs_diff=diff,
                    perturbation_mode=mode,
                    reason=(
                        f"Prefix-invariance violated at timestamp index {leak_tp} ({leak_key}) under `{mode}` "
                        f"(max_abs_diff={diff:.3e}, estimated look-ahead horizon={horizon} bars)."
                    ),
                )

    return CausalityProbeReport(
        verdict="PASS",
        n_rows=n,
        probes_executed=probes,
        observed_leak_idx=None,
        observed_leak_label=None,
        estimated_horizon_bars=0,
        max_abs_diff=0.0,
        perturbation_mode=None,
        reason=f"Prefix-invariance held across {probes} deterministic probes (atol={atol:.1e}, rtol={rtol:.1e}).",
    )
