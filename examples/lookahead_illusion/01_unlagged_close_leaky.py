"""Trap 1 (LEAKY): Unlagged same-bar close breakout on SPY (TR006).

Computes 5-day trend signal (`close > ma5`) from bar-t close and multiplies
directly by bar-t return without `.shift(1)` — the #1 pandas backtest bug.
"""

import numpy as np
import pandas as pd


def run_strategy(spy_df: pd.DataFrame, fee_bps: float = 5.0) -> pd.Series:
    df = spy_df.copy()
    df["returns"] = df["adj_close"].pct_change().fillna(0.0)
    ma5 = df["adj_close"].rolling(5).mean()
    df["signal"] = np.where(df["adj_close"] > ma5, 1.0, -1.0)
    turnover = df["signal"].diff().abs().fillna(0.0)
    # LEAK (TR006): unlagged signal multiplied by same-bar returns!
    df["strat_ret"] = df["signal"] * df["returns"] - turnover * (fee_bps / 10000.0)
    return df["strat_ret"].iloc[6:]
