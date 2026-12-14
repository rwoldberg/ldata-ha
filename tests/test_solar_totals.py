"""A load center's Watts and Amps leave out what its solar breakers feed in."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from custom_components.ldata import sensor
from custom_components.ldata.ldata_service import LDATAService
from custom_components.ldata.solar import load_watts

PANEL = "panel-1"


def _breaker(kind: str | None, p1: float, p2: float = 0.0, c1: float = 0.0, c2: float = 0.0) -> dict:
    return {
        "panel_id": PANEL,
        "branch_type": kind,
        "power": p1 + p2,
        "power1": p1,
        "power2": p2,
        "current1": c1,
        "current2": c2,
    }


@pytest.mark.parametrize(
    ("kind", "power", "load"),
    [
        ("Solar", 1565.0, 0.0),
        ("Solar", -40.0, 40.0),
        ("Solar", 0.0, 0.0),
        ("Furnace", 173.0, 173.0),
        ("", 5.0, 5.0),
        (None, 5.0, 5.0),
        ("Solar", None, None),
    ],
)
def test_only_what_a_solar_breaker_draws_is_load(kind, power, load) -> None:
    assert load_watts({"branch_type": kind, "power": power}) == load


def _totals(*breakers: dict) -> dict:
    """Every figure the load center's total sensors report for these breakers."""
    coordinator = SimpleNamespace(
        data={"breakers": {f"b{i}": b for i, b in enumerate(breakers)}},
        user="u",
        config_entry=SimpleNamespace(options={}, entry_id="e"),
        _service=MagicMock(),
    )
    service = LDATAService("", "", None)
    service._recalc_total_power(coordinator.data, PANEL)
    entity = {"id": PANEL, "serialNumber": PANEL, "name": "Panel", "model": "LWHEM", "firmware": "2.0", "data": {}}

    def value(kind: int, leg: str) -> float:
        return sensor.LDATATotalUsageSensor(coordinator, dict(entity), sensor.SENSOR_TYPES[kind], leg).total_values()

    return {
        "watts": value(sensor.POWER, "both"),
        "watts1": value(sensor.POWER, "1"),
        "watts2": value(sensor.POWER, "2"),
        "amps": value(sensor.CURRENT, "both"),
        "amps1": value(sensor.CURRENT, "1"),
        "amps2": value(sensor.CURRENT, "2"),
    }


def test_production_is_left_out_of_watts_and_amps() -> None:
    totals = _totals(
        _breaker("Solar", 780, 785, 6.9, 6.9),
        _breaker("Solar", 808, 808, 7.0, 7.0),
        _breaker("Furnace", 173, c1=1.6),
        _breaker("Dryer", 1200, 1200, 10.0, 10.0),
    )
    assert totals == pytest.approx(
        {"watts": 2573, "watts1": 1373, "watts2": 1200, "amps": 21.6, "amps1": 11.6, "amps2": 10.0}
    )


def test_what_a_solar_breaker_draws_counts_on_both_legs() -> None:
    totals = _totals(_breaker("Solar", -15, -15, 0.2, 0.2), _breaker("Lights", 100, c1=0.9))
    assert totals == pytest.approx(
        {"watts": 130, "watts1": 115, "watts2": 15, "amps": 1.3, "amps1": 1.1, "amps2": 0.2}
    )


def test_a_feed_drawing_on_one_leg_and_exporting_on_the_other() -> None:
    """Net draw: the leg that draws is load, the exporting one adds nothing."""
    totals = _totals(_breaker("Solar", -300, 100, 2.5, 0.8))
    assert totals == pytest.approx(
        {"watts": 200, "watts1": 300, "watts2": 0, "amps": 2.5, "amps1": 2.5, "amps2": 0}
    )
    totals = _totals(_breaker("Solar", 100, -300, 0.8, 2.5))
    assert (totals["amps1"], totals["amps2"], totals["amps"]) == pytest.approx((0, 2.5, 2.5))
    # Net export: nothing, though one leg draws.
    assert set(_totals(_breaker("Solar", -100, 300, 0.8, 2.5)).values()) == {0.0}


def test_the_total_read_from_the_listing_leaves_production_out_too() -> None:
    def record(id_: str, position: int, kind: str, power: float) -> dict:
        return {
            "id": id_,
            "name": id_,
            "model": "LB120",
            "currentRating": 20,
            "position": position,
            "poles": 1,
            "serialNumber": f"S-{id_}",
            "hwVersion": "",
            "firmwareVersionMeter": "",
            "canRemoteOn": False,
            "currentState": "ManualON",
            "remoteState": "RemoteON",
            "branchType": kind,
            "power": power,
            "power2": 0,
            "rmsCurrent": 0,
            "rmsCurrent2": 0,
        }

    data = LDATAService("", "", None).parse_panels(
        [
            {
                "id": PANEL,
                "name": "Panel",
                "ModuleType": "WHEMS",
                "residentialBreakers": [
                    record("PV", 1, "Solar", 1500),
                    record("INVERTER", 3, "Solar", -25),
                    record("LIGHTS", 5, "Lights", 300),
                ],
            }
        ]
    )
    assert data[PANEL + "totalPower"] == pytest.approx(325)
