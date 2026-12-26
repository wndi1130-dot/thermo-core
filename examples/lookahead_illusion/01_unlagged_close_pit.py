"""Trap 1 (PiT FIXED): Properly lagged next-bar 5-day trend breakout on SPY.

Signals formed at bar-t close are shifted forward by 1 bar (`.shift(1)`)
so trades execute strictly on bar t+1 returns.
"""

import numpy as np
import pandas as pd


def run_strategy(spy_df: pd.DataFrame, fee_bps: float = 5.0) -> pd.Series:
    df = spy_df.copy()
    df["returns"] = df["adj_close"].pct_change().fillna(0.0)
    ma5 = df["adj_close"].rolling(5).mean()
    raw = pd.Series(np.where(df["adj_close"] > ma5, 1.0, -1.0), index=df.index)
    df["signal"] = raw.shift(1).fillna(0.0)
    turnover = df["signal"].diff().abs().fillna(0.0)
    df["strat_ret"] = df["signal"] * df["returns"] - turnover * (fee_bps / 10000.0)
    return df["strat_ret"].iloc[6:]
