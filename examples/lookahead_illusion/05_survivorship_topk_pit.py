"""Trap 5 (PiT FIXED): Causal monthly trailing 12-month top-3 momentum across 14 US ETFs."""

import numpy as np
import pandas as pd


def run_strategy(panel_prices: pd.DataFrame, fee_bps: float = 5.0) -> pd.Series:
    rets = panel_prices.pct_change().fillna(0.0)
    trailing_12m = panel_prices.pct_change(252)
    weights = pd.DataFrame(0.0, index=panel_prices.index, columns=panel_prices.columns)
    rebal_dates = panel_prices.resample("ME").last().index
    cur_w = pd.Series(0.0, index=panel_prices.columns)
    for dt in panel_prices.index[252:]:
        if dt in rebal_dates:
            scores = trailing_12m.loc[dt].dropna()
            if len(scores) >= 3:
                winners = scores.sort_values(ascending=False).index[:3]
                cur_w = pd.Series(0.0, index=panel_prices.columns)
                cur_w.loc[winners] = 1.0 / 3.0
        weights.loc[dt] = cur_w
    lagged_w = weights.shift(1).fillna(0.0)
    turnover = lagged_w.diff().abs().sum(axis=1).fillna(0.0)
    port = (lagged_w * rets).sum(axis=1) - turnover * (fee_bps / 10000.0)
    bench = rets.mean(axis=1)
    return (port - bench).iloc[253:]
