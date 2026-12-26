"""Trap 4 (LEAKY): Backward-fill imputation on missing QQQ bars (TR003).

Realistic 15% feed-dropout timestamps filled with `.bfill()` copy tomorrow's
observed price backward into today's missing bar; trading only after gap
re-observations reveals tomorrow's move with near-100% foresight.
"""

import numpy as np
import pandas as pd


def run_strategy(qqq_df: pd.DataFrame, fee_bps: float = 5.0) -> pd.Series:
    df = qqq_df.copy()
    df["returns"] = df["adj_close"].pct_change().fillna(0.0)
    rng = np.random.default_rng(42)
    observed = df["adj_close"].copy()
    drop_mask = rng.random(len(observed)) < 0.15
    drop_mask[0] = False
    drop_mask[-1] = False
    observed.loc[drop_mask] = np.nan
    # LEAK (TR003): backward fill copies tomorrow's price into today's NaN!
    filled = observed.bfill()
    gap_jump = filled.pct_change().fillna(0.0)
    raw = pd.Series(np.where(drop_mask, np.sign(gap_jump), 0.0), index=df.index)
    df["signal"] = raw.shift(1).fillna(0.0)
    turnover = df["signal"].diff().abs().fillna(0.0)
    df["strat_ret"] = df["signal"] * df["returns"] - turnover * (fee_bps / 10000.0)
    return df["strat_ret"].iloc[5:]
