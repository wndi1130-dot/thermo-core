"""thermo-referee: Zero-config Rust look-ahead leakage linter, PiT DAG verifier & E-Process RLVR gate."""

from .cli import check_plan, ebh_csv, find_referee_bin, gate_csv, run_cli, scan
from .pit import CausalityProbeReport, PitSession, probe_causality

__version__ = "0.3.0"

__all__ = [
    "__version__",
    "CausalityProbeReport",
    "PitSession",
    "check_plan",
    "ebh_csv",
    "find_referee_bin",
    "gate_csv",
    "probe_causality",
    "run_cli",
    "scan",
]
