"""Backward-compatible shim re-exporting `thermo_referee.pit`.

Prefer `from thermo_referee import PitSession, CausalityProbeReport, probe_causality`.
"""

from thermo_referee.pit import CausalityProbeReport, PitSession, probe_causality

__all__ = ["CausalityProbeReport", "PitSession", "probe_causality"]
