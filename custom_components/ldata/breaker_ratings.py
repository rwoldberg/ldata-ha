"""The size of a breaker Leviton reports no rating for.

Leviton stores a rating for a smart breaker only. A standard breaker that
Metering Accessories meter (model LSBMA) has none: the accessories report
their own 125 A, which says nothing about the breaker. The user gives the size
in the integration's options (see OptionsFlow in config_flow.py), where it is
kept as

    options["breaker_ratings"] = {"<panel id>": {"<breaker position>": 100}}

in amps, for the position of the breaker the accessories meter. The panel's
Cloud Connected entity lists those breakers with the size (binary_sensor.py),
so the panel card draws them with it on a dashboard and on the sidebar page
alike.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .sub_panels import amps

BREAKER_RATINGS = "breaker_ratings"


def breaker_ratings(options: Mapping[str, Any]) -> dict[str, dict[int, float]]:
    """Return {panel id: {breaker position: amps}} for the sizes the user gave.

    Anything malformed is left out.
    """
    raw = options.get(BREAKER_RATINGS)
    ratings: dict[str, dict[int, float]] = {}
    if not isinstance(raw, Mapping):
        return ratings
    for panel_id, sizes in raw.items():
        if not isinstance(panel_id, str) or not isinstance(sizes, Mapping):
            continue
        for position, size in sizes.items():
            try:
                here = int(position)
            except (TypeError, ValueError):
                continue
            amps_given = amps(size)
            if amps_given is not None:
                ratings.setdefault(panel_id, {})[here] = amps_given
    return ratings


def rating_of(options: Mapping[str, Any], panel_id: Any, position: Any) -> float | None:
    """Return the size the user gave the breaker at a position of a panel, if any."""
    try:
        here = int(position)
    except (TypeError, ValueError):
        return None
    return breaker_ratings(options).get(panel_id, {}).get(here)
