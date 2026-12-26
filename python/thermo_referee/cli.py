"""Zero-dependency Python wrapper around the bundled `thermo-referee` Rust CLI binary."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path
from typing import Any, Sequence


def find_referee_bin() -> str:
    """Locate the native `thermo-referee` binary bundled with this package or on PATH."""
    env_override = os.environ.get("THERMO_REFEREE_BIN")
    if env_override:
        return env_override

    exe_name = "thermo-referee.exe" if os.name == "nt" else "thermo-referee"
    candidates: list[Path] = []

    scripts_dir = sysconfig.get_path("scripts")
    if scripts_dir:
        candidates.append(Path(scripts_dir) / exe_name)

    candidates.append(Path(sys.executable).resolve().parent / exe_name)

    for scheme in ("posix_user", "nt_user", "posix_prefix", "nt"):
        try:
            user_scripts = sysconfig.get_path("scripts", scheme=scheme)
        except KeyError:
            continue
        if user_scripts:
            candidates.append(Path(user_scripts) / exe_name)

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    on_path = shutil.which("thermo-referee")
    if on_path:
        return on_path

    raise FileNotFoundError(
        "Could not locate the `thermo-referee` binary. Install the `thermo-referee` wheel, "
        "build with `cargo build --release -p thermo-referee`, or set THERMO_REFEREE_BIN."
    )


def run_cli(
    args: Sequence[str],
    *,
    stdin_text: str | None = None,
    bin_path: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run the `thermo-referee` CLI with arbitrary arguments."""
    exe = bin_path or find_referee_bin()
    return subprocess.run(
        [exe, *args],
        input=stdin_text,
        text=True,
        capture_output=True,
        check=False,
    )


def scan(
    *paths: str | os.PathLike[str],
    fail_on: str = "high",
    include_tests: bool = False,
    fmt: str = "json",
    bin_path: str | None = None,
) -> tuple[int, dict[str, Any] | str]:
    """Run `thermo-referee scan` on one or more files or directories."""
    if not paths:
        raise ValueError("scan() requires at least one file or directory path")
    cli_args = ["scan", "--format", fmt, "--fail-on", fail_on]
    if include_tests:
        cli_args.append("--include-tests")
    cli_args.append("--")
    cli_args.extend(os.fspath(p) for p in paths)
    proc = run_cli(cli_args, bin_path=bin_path)
    if fmt in ("json", "sarif") and proc.stdout.strip():
        return proc.returncode, json.loads(proc.stdout)
    return proc.returncode, proc.stdout if proc.stdout else proc.stderr


def check_plan(
    plan: dict[str, Any] | str,
    *,
    bin_path: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Verify a Point-in-Time DAG plan dict or JSON string via `thermo-referee check - --json`."""
    payload = plan if isinstance(plan, str) else json.dumps(plan)
    proc = run_cli(["check", "-", "--json"], stdin_text=payload, bin_path=bin_path)
    out = json.loads(proc.stdout) if proc.stdout.strip() else {"stderr": proc.stderr}
    return proc.returncode, out


def gate_csv(
    csv_path: str | os.PathLike[str],
    *,
    method: str = "combined",
    alpha: float = 0.05,
    family_size: int = 1,
    downside_bound: float = 0.02,
    hurdle_annual: float = 0.0,
    days_per_year: float = 252.0,
    ret_col: str | None = None,
    bench_col: str | None = None,
    bin_path: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run the anytime-valid E-Process RLVR gate on a returns CSV."""
    cli_args = [
        "gate",
        os.fspath(csv_path),
        "--method",
        method,
        "--alpha",
        str(alpha),
        "--family-size",
        str(family_size),
        "--downside-bound",
        str(downside_bound),
        "--hurdle-annual",
        str(hurdle_annual),
        "--days-per-year",
        str(days_per_year),
    ]
    if ret_col is not None:
        cli_args.extend(["--ret-col", ret_col])
    if bench_col is not None:
        cli_args.extend(["--bench-col", bench_col])
    proc = run_cli(cli_args, bin_path=bin_path)
    out = json.loads(proc.stdout) if proc.stdout.strip() else {"stderr": proc.stderr}
    return proc.returncode, out


def ebh_csv(
    csv_path: str | os.PathLike[str],
    *,
    alpha: float = 0.05,
    family_size: int | None = None,
    bin_path: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run Wang & Ramdas (2022) e-BH FDR control on a CSV of candidate e-values."""
    cli_args = ["ebh", os.fspath(csv_path), "--alpha", str(alpha)]
    if family_size is not None:
        cli_args.extend(["--family-size", str(family_size)])
    proc = run_cli(cli_args, bin_path=bin_path)
    out = json.loads(proc.stdout) if proc.stdout.strip() else {"stderr": proc.stderr}
    return proc.returncode, out
