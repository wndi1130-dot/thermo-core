"""Trap 6 (LEAKY): Forward as-of monthly regime release-lag join on SPY (TR005).

Merges monthly realized regime (released at month-end + 15 days) using
`pd.merge_asof(..., direction='forward')`, peeking at the month's full return
regime before the month plays out (+1 bull / -1 bear timing).
"""

import numpy as np
import pandas as pd


def run_strategy(spy_df: pd.DataFrame, fee_bps: float = 5.0) -> pd.Series:
    df = spy_df.copy().reset_index(drop=True)
    df["date"] = pd.to_datetime(df["date"])
    df["returns"] = df["adj_close"].pct_change().fillna(0.0)

    m = df.set_index("date")["returns"].resample("ME").agg(["mean"]).reset_index()
    m["release_date"] = m["date"] + pd.Timedelta(days=15)
    m["regime_dir"] = np.where(m["mean"] > 0.0, 1.0, -1.0)

    # LEAK (TR005): direction='forward' joins bar t to the upcoming month's release!
    joined = pd.merge_asof(
        df.sort_values("date"),
        m[["release_date", "regime_dir"]].sort_values("release_date"),
        left_on="date",
        right_on="release_date",
        direction="forward",
    )
    raw = joined["regime_dir"].fillna(0.0)
    joined["signal"] = raw.shift(1).fillna(0.0)
    turnover = joined["signal"].diff().abs().fillna(0.0)
    strat = joined["signal"] * joined["returns"] - turnover * (fee_bps / 10000.0)
    return strat.iloc[30:-20]
