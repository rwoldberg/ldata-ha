"""What a solar breaker counts for in its load center's Watts and Amps.

A breaker whose Circuit Type is "Solar" in the My Leviton app supplies its load
center: its watts are positive for what it feeds in and negative for what it
draws. Only what it draws is load, as for the load center's Daily Consumption.
"""

from __future__ import annotations

from typing import Any


def is_solar(breaker: dict) -> bool:
    """Return True for a breaker typed as solar."""
    return breaker.get("branch_type") == "Solar"


def load_watts(breaker: dict) -> Any:
    """Return the watts of a breaker that are load, or None without a reading."""
    power = breaker.get("power")
    if power is None or not is_solar(breaker):
        return power
    return max(-float(power), 0.0)
