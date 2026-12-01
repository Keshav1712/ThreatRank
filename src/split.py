"""Temporal split with an explicit embargo gap.

Windows are anchored to the snapshot date so that every row in the test slice
has had a full ``horizon + buffer`` days of follow-up, and so that no CVE in
the test window can share an exploitation campaign with the training window.

    train |  embargo  |  val  |  embargo  |  test
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import date, timedelta

import pandas as pd


@dataclass
class SplitWindows:
    train_end: date
    val_start: date
    val_end: date
    test_start: date
    test_end: date

    def as_dict(self) -> dict:
        return {k: v.isoformat() for k, v in asdict(self).items()}


def compute_windows(snapshot: date, horizon: int, buffer_days: int,
                    embargo: int, test_window: int, val_window: int) -> SplitWindows:
    test_end = snapshot - timedelta(days=horizon + buffer_days)
    test_start = test_end - timedelta(days=test_window)
    val_end = test_start - timedelta(days=embargo)
    val_start = val_end - timedelta(days=val_window)
    train_end = val_start - timedelta(days=embargo)
    return SplitWindows(train_end, val_start, val_end, test_start, test_end)


def assign_split(df: pd.DataFrame, windows: SplitWindows) -> pd.Series:
    d = df["published"].dt.date
    split = pd.Series("excluded", index=df.index, dtype="object")
    split[d <= windows.train_end] = "train"
    split[(d >= windows.val_start) & (d <= windows.val_end)] = "val"
    split[(d >= windows.test_start) & (d <= windows.test_end)] = "test"
    return split
