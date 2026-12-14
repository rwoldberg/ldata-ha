"""A CT clamp's sensors say what Leviton uses the clamp for, so the panel card can find the grid clamp even when it was renamed."""

from unittest.mock import MagicMock

from custom_components.ldata.ldata_service import LDATAService
from custom_components.ldata.sensor import LDATACTDailyUsageSensor, LDATACTOutputSensor, POWER, SENSOR_TYPES


def _coordinator() -> MagicMock:
    coordinator = MagicMock()
    coordinator.user = "test-user"
    coordinator.data = {}
    coordinator.async_add_listener.return_value = MagicMock()
    return coordinator


def _panel(cts: list[dict]) -> dict:
    return {
        "id": "1000_ABCD", "name": "Main", "model": "LWHEM", "ModuleType": "WHEMS", "connected": True,
        "rmsVoltage": 120.0, "rmsVoltage2": 120.0, "version": "2.0.0",
        "residentialBreakers": [],
        "CTs": cts,
    }


def test_the_usage_type_is_kept_with_the_clamp() -> None:
    data = LDATAService("", "", None).parse_panels(
        [_panel([{"id": 7, "usageType": "GRID", "channel": 1}, {"id": 8, "usageType": "SOLAR", "channel": 2}, {"id": 9, "usageType": "NOT_USED"}])]
    )
    usage = {ct["id"]: ct["usage_type"] for ct in data["cts"].values()}
    assert usage == {"7": "GRID", "8": "SOLAR"}


def test_a_clamp_without_a_usage_type_has_none() -> None:
    data = LDATAService("", "", None).parse_panels([_panel([{"id": 7, "usageType": None, "channel": 2}])])
    assert data["cts"]["7"]["usage_type"] is None


def _ct(**over) -> dict:
    return {"id": "ct-1", "panel_id": "panel-1", "name": "Main Panel - Grid Power", "channel": 1, "power": 120.0, **over}


def test_the_clamp_sensors_publish_the_usage_type() -> None:
    power = LDATACTOutputSensor(_coordinator(), _ct(usage_type="GRID"), SENSOR_TYPES[POWER])
    daily = LDATACTDailyUsageSensor(_coordinator(), _ct(usage_type="GRID"))
    assert power.extra_state_attributes["usage_type"] == "GRID"
    assert daily.extra_state_attributes["usage_type"] == "GRID"


def test_a_clamp_without_a_usage_type_publishes_none_of_it() -> None:
    for usage in (None, ""):
        power = LDATACTOutputSensor(_coordinator(), _ct(usage_type=usage), SENSOR_TYPES[POWER])
        assert "usage_type" not in power.extra_state_attributes
    # And a clamp record from before this field existed.
    power = LDATACTOutputSensor(_coordinator(), _ct(), SENSOR_TYPES[POWER])
    assert "usage_type" not in power.extra_state_attributes
    assert power.extra_state_attributes["channel"] == 1
