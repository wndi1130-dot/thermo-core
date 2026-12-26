"""Trap 5 (LEAKY): Full-sample top-3 survivorship selection across 14 US ETFs (TR009).

Selects the 3 winning ETFs over the full 2015–2024 sample using `.nlargest(3)`,
then measures excess daily return over the 14-ETF equal-weight universe.
"""

import pandas as pd


def run_strategy(panel_prices: pd.DataFrame, fee_bps: float = 5.0) -> pd.Series:
    rets = panel_prices.pct_change().fillna(0.0)
    total_returns = panel_prices.iloc[-1] / panel_prices.iloc[0] - 1.0
    # LEAK (TR009): picks 2015–2024 winners ex post using full-sample performance!
    top3 = total_returns.nlargest(3).index
    port = rets[top3].mean(axis=1)
    bench = rets.mean(axis=1)
    # Initial entry cost only
    cost = pd.Series(0.0, index=rets.index)
    cost.iloc[253] = fee_bps / 10000.0
    return (port - bench - cost).iloc[253:]
