"""Trap 2 (LEAKY): Centered 20-day moving-average slope filter on SPY (TR002).

`rolling(20, center=True)` peaks 10 trading days into the future, so its daily
slope `ma20 > ma20.shift(1)` turns positive days before a rally begins.
"""

import numpy as np
import pandas as pd


def run_strategy(spy_df: pd.DataFrame, fee_bps: float = 5.0) -> pd.Series:
    df = spy_df.copy()
    df["returns"] = df["adj_close"].pct_change().fillna(0.0)
    # LEAK (TR002): centered rolling smoother averages future bars [t+1..t+10]!
    ma20 = df["adj_close"].rolling(20, center=True).mean()
    raw = pd.Series(np.where(ma20 > ma20.shift(1), 1.0, -1.0), index=df.index)
    df["signal"] = raw.shift(1).fillna(0.0)
    turnover = df["signal"].diff().abs().fillna(0.0)
    df["strat_ret"] = df["signal"] * df["returns"] - turnover * (fee_bps / 10000.0)
    return df["strat_ret"].iloc[21:-10]
