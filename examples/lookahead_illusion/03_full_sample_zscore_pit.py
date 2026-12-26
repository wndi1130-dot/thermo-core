"""Trap 3 (PiT FIXED): Causal expanding z-score regime mean-reversion on TLT."""

import numpy as np
import pandas as pd


def run_strategy(tlt_df: pd.DataFrame, fee_bps: float = 5.0) -> pd.Series:
    df = tlt_df.copy()
    df["returns"] = df["adj_close"].pct_change().fillna(0.0)
    mu = df["adj_close"].expanding(60).mean()
    sd = df["adj_close"].expanding(60).std()
    z = (df["adj_close"] - mu) / sd
    raw = pd.Series(np.where(z > 1.0, -1.0, np.where(z < -1.0, 1.0, 0.0)), index=df.index)
    df["signal"] = raw.shift(1).fillna(0.0)
    turnover = df["signal"].diff().abs().fillna(0.0)
    df["strat_ret"] = df["signal"] * df["returns"] - turnover * (fee_bps / 10000.0)
    return df["strat_ret"].iloc[60:]
