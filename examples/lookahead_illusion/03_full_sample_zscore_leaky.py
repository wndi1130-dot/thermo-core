"""Trap 3 (LEAKY): Full-sample z-score regime mean-reversion on TLT (TR004).

Computes mean and standard deviation across the full 2015–2024 sample, leaking
the 2020 peak and 2022–2024 bond bear market backward into earlier signals.
"""

import numpy as np
import pandas as pd


def run_strategy(tlt_df: pd.DataFrame, fee_bps: float = 5.0) -> pd.Series:
    df = tlt_df.copy()
    df["returns"] = df["adj_close"].pct_change().fillna(0.0)
    # LEAK (TR004): full-sample mean/std across all 10 years!
    z = (df["adj_close"] - df["adj_close"].mean()) / df["adj_close"].std()
    raw = pd.Series(np.where(z > 1.0, -1.0, np.where(z < -1.0, 1.0, 0.0)), index=df.index)
    df["signal"] = raw.shift(1).fillna(0.0)
    turnover = df["signal"].diff().abs().fillna(0.0)
    df["strat_ret"] = df["signal"] * df["returns"] - turnover * (fee_bps / 10000.0)
    return df["strat_ret"].iloc[60:]
