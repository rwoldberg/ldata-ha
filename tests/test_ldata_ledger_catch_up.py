"""A panel's switch to the ledger does not lose the hours the ledger booked before it.

The ledger books every hourly delta from the start, also while a panel is
still undecided and its sensors follow the lifetime counter path. That path
reads a DAU's hourly deltas as counters: after a restored lifetime value of
more than 1 kWh it drops the small values as bandwidth-toggle transients and
rejects a lifetime-sized one as a decrease, so the state can stay frozen
(2026-11-24, a second DAU: 12.5 h until the switch, 8.3 kWh missing from the
lifetime statistics, added back by hand). At the switch the sensors now add
what the ledger booked since their state last moved.
"""

import asyncio
import datetime
import random
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from homeassistant.core import State
from homeassistant.helpers.restore_state import RestoredExtraData
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from custom_components.ldata import sensor
from custom_components.ldata.ldata_energy import LDATAEnergyLedger
from tests.test_ldata_energy_mode import (  # noqa: F401  (fixtures)
    PANEL,
    _dau_hour,
    _dau_service,
    _pacific_time,
    _sensors,
    _ts,
    _update,
    clock,
)
from tests.test_ldata_hourly_energy import (  # noqa: F401  (fixtures)
    BREAKER,
    _Coordinator,
    _daily_sensor,
    sensor_clock,
)

DAY14 = datetime.date(2026, 10, 14)


def _stub_service(ledger: LDATAEnergyLedger, mode: dict, ldata: bool = True):
    """A service whose panel is on the ledger once ``mode["hourly"]`` is set."""
    return SimpleNamespace(
        energy_ledger=ledger,
        panel_uses_hourly_energy=lambda panel_id: mode["hourly"],
        panel_is_ldata=lambda panel_id: ldata,
        panel_has_hw_counters=lambda panel_id: False,
    )


def _lifetime(ledger, mode, ldata: bool = True):
    coordinator = _Coordinator(_stub_service(ledger, mode, ldata), {"tech": dict(BREAKER)})
    entity = sensor.LDATABreakerEnergyUsageSensor(
        coordinator, dict(BREAKER), sensor.SENSOR_TYPES[sensor.CONSUMPTION]
    )
    entity.async_write_ha_state = MagicMock()
    return entity


def _book(ledger, hour: int, kwh: float) -> None:
    ledger.apply("tech", 15, {"1": kwh}, _ts(14, hour, 0, 29), "WS")


def _frozen_state_on_the_counter_path(entity) -> None:
    """Stand for the counter path: the state does not move."""
    entity._update_from_source = lambda: None


def _counter_path_accepts(entity, value: float) -> None:
    """Stand for the counter path accepting a reading of ``value``."""

    def accept() -> None:
        entity._state = value

    entity._update_from_source = accept


# ── Lifetime sensor ────────────────────────────────────────────────────


def test_switch_adds_what_the_ledger_booked_while_the_state_was_frozen(sensor_clock) -> None:  # noqa: F811
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    entity._state = 20.0  # Restored from 2.1.0.
    sensor_clock.value = _ts(14, 9, 10)
    _frozen_state_on_the_counter_path(entity)
    entity._state_update()
    assert entity._state == 20.0

    for hour, kwh in [(10, 0.4), (11, 0.1), (12, 3.0)]:
        _book(ledger, hour, kwh)
        sensor_clock.value = _ts(14, hour, 5)
        entity._state_update()
    assert entity._state == 20.0
    assert entity.extra_state_attributes["ledger_mark"] == 0.0

    mode["hourly"] = True
    del entity._update_from_source
    _book(ledger, 13, 0.25)
    sensor_clock.value = _ts(14, 13, 5)
    entity._state_update()

    assert entity._state == pytest.approx(20.0 + 0.4 + 0.1 + 3.0 + 0.25)
    assert entity._ledger_ref == pytest.approx(3.75)
    assert entity._ledger_mark is None
    assert "ledger_mark" not in entity.extra_state_attributes

    # From there on it grows by the booked hours only.
    _book(ledger, 14, 0.5)
    sensor_clock.value = _ts(14, 14, 5)
    entity._state_update()
    assert entity._state == pytest.approx(24.25)


def test_what_the_state_already_followed_is_not_added_again(sensor_clock) -> None:  # noqa: F811
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    entity._state = 5.0
    sensor_clock.value = _ts(14, 9, 10)
    _frozen_state_on_the_counter_path(entity)
    entity._state_update()

    _book(ledger, 10, 1.0)
    sensor_clock.value = _ts(14, 10, 5)
    entity._state_update()
    assert entity._state == 5.0

    # The counter path accepts a reading (the state moves to 5.8).
    _counter_path_accepts(entity, 5.8)
    _book(ledger, 11, 0.5)
    sensor_clock.value = _ts(14, 11, 5)
    entity._state_update()
    assert entity._state == 5.8
    assert entity._ledger_mark == pytest.approx(1.5)

    # Frozen again, the ledger books two more hours; the switch adds those only.
    _frozen_state_on_the_counter_path(entity)
    _book(ledger, 12, 0.5)
    _book(ledger, 13, 0.25)
    sensor_clock.value = _ts(14, 13, 5)
    entity._state_update()
    mode["hourly"] = True
    del entity._update_from_source
    entity._state_update()
    assert entity._state == pytest.approx(5.8 + 0.75)


def test_a_state_that_was_never_frozen_gets_no_credit(sensor_clock) -> None:  # noqa: F811
    """A state that moves with every update (power×time, say) is up to date at the switch."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    entity._state = 5.0
    sensor_clock.value = _ts(14, 9, 10)
    for hour in range(10, 14):
        _counter_path_accepts(entity, entity._state + 0.3)
        _book(ledger, hour, 0.3)
        sensor_clock.value = _ts(14, hour, 5)
        entity._state_update()
    assert entity._state == pytest.approx(6.2)

    mode["hourly"] = True
    del entity._update_from_source
    entity._state_update()
    assert entity._state == pytest.approx(6.2)


def test_a_state_restored_before_the_ledger_existed_gets_no_credit(sensor_clock) -> None:  # noqa: F811
    """An upgrade that finds the panel on the ledger at once: no mark, no credit."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": True}
    entity = _lifetime(ledger, mode)
    entity._state = 1156.3
    _book(ledger, 16, 0.03)
    sensor_clock.value = _ts(14, 16, 5)
    entity._state_update()
    assert entity._state == 1156.3
    assert entity._ledger_mark is None


def test_a_panel_that_is_not_ldata_keeps_no_mark(sensor_clock) -> None:  # noqa: F811
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode, ldata=False)
    entity._state = 5.0
    sensor_clock.value = _ts(14, 9, 10)
    _counter_path_accepts(entity, 5.5)
    entity._state_update()
    assert entity._ledger_mark is None
    assert "ledger_mark" not in entity.extra_state_attributes


def test_a_restart_before_the_switch_keeps_the_mark(sensor_clock, monkeypatch) -> None:  # noqa: F811
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    entity._state = 20.0
    sensor_clock.value = _ts(14, 9, 10)
    _frozen_state_on_the_counter_path(entity)
    entity._state_update()
    _book(ledger, 10, 0.4)
    _book(ledger, 11, 0.6)
    sensor_clock.value = _ts(14, 11, 5)
    entity._state_update()

    state = State(
        "sensor.tech_energy", str(entity.native_value), dict(entity.extra_state_attributes)
    )
    extra = entity.extra_restore_state_data
    restarted = _lifetime(ledger, mode)
    restarted.hass = MagicMock()
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    restarted.async_get_last_state = AsyncMock(return_value=state)
    restarted.async_get_last_extra_data = AsyncMock(
        return_value=None if extra is None else RestoredExtraData(extra.as_dict())
    )
    asyncio.run(restarted.async_added_to_hass())
    assert restarted._state == 20.0
    assert restarted._ledger_mark == 0.0

    _frozen_state_on_the_counter_path(restarted)
    _book(ledger, 12, 0.25)
    sensor_clock.value = _ts(14, 12, 5)
    restarted._state_update()
    mode["hourly"] = True
    del restarted._update_from_source
    restarted._state_update()
    # The hours before the restart count too.
    assert restarted._state == pytest.approx(21.25)


def test_a_state_recorded_as_unknown_keeps_the_first_updates_reference(sensor_clock, monkeypatch) -> None:  # noqa: F811
    """The first update runs before the restore; an unknown state has nothing to restore."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": True}
    _book(ledger, 10, 1.0)
    entity = _lifetime(ledger, mode)
    entity.hass = MagicMock()
    sensor_clock.value = _ts(14, 10, 5)
    entity._state_update()
    assert (entity._state, entity._ledger_ref) == (pytest.approx(1.0), pytest.approx(1.0))

    state = State("sensor.tech_energy", "unknown", {"ledger_ref": 0.2, "ledger_mark": 0.1})
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    entity.async_get_last_state = AsyncMock(return_value=state)
    entity.async_get_last_extra_data = AsyncMock(return_value=None)
    asyncio.run(entity.async_added_to_hass())
    assert entity._ledger_ref == pytest.approx(1.0)
    assert entity._ledger_mark is None

    _book(ledger, 11, 0.5)
    sensor_clock.value = _ts(14, 11, 5)
    entity._state_update()
    # Only the new hour; a stale reference of 0.2 would add 1.3.
    assert entity._state == pytest.approx(1.5)


def test_a_state_recorded_as_unknown_keeps_the_stored_mark(sensor_clock, monkeypatch) -> None:  # noqa: F811
    """Not following the ledger, the first update before the restore did not take a mark (panel not known yet)."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode, ldata=False)
    entity.hass = MagicMock()
    _frozen_state_on_the_counter_path(entity)
    sensor_clock.value = _ts(14, 9, 10)
    entity._state_update()
    assert entity._ledger_mark is None

    state = State("sensor.tech_energy", "unknown", {"ledger_mark": 5.0})
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    entity.async_get_last_state = AsyncMock(return_value=state)
    entity.async_get_last_extra_data = AsyncMock(return_value=None)
    asyncio.run(entity.async_added_to_hass())
    assert entity._ledger_mark == 5.0


# ── Daily sensor ───────────────────────────────────────────────────────


def test_daily_sensor_takes_the_ledger_total_when_it_missed_hours(sensor_clock) -> None:  # noqa: F811
    ledger = LDATAEnergyLedger()
    entity = _daily_sensor(ledger)
    # The counter path left today's state at 1.0 kWh.
    entity._state = 1.0
    entity._last_date = DAY14
    for hour, kwh in [(10, 0.5), (11, 2.0), (12, 0.75)]:
        _book(ledger, hour, kwh)
    sensor_clock.value = _ts(14, 13, 5)
    entity._state_update()
    assert entity._state == pytest.approx(3.25)

    _book(ledger, 13, 0.25)
    sensor_clock.value = _ts(14, 14, 5)
    entity._state_update()
    assert entity._state == pytest.approx(3.5)


# ── The whole switch on the real service ───────────────────────────────


def test_switch_on_the_service_credits_lifetime_and_daily(clock) -> None:  # noqa: F811
    """A DAU whose lifetime sensor was restored above 1 kWh, as after the upgrade."""
    rng = random.Random(116)
    service = _dau_service(clock)
    lifetime, daily = _sensors(service, "b2")
    lifetime._state = 20.0
    daily._state = 0.2
    daily._last_date = DAY14
    _update(lifetime, daily)
    # What the ledger booked before the sensor's first update (the listing's
    # first values) is in the restored state already.
    start = lifetime._ledger_mark
    assert start == pytest.approx(service.energy_ledger.lifetime("b2"))

    hour = 10
    while not service.panel_uses_hourly_energy(PANEL):
        _dau_hour(service, clock, rng, 14, hour)
        service.energy_ledger.mark_saved(service.energy_ledger.take_unsaved())
        clock.value += 60
        if not service.panel_uses_hourly_energy(PANEL):
            _update(lifetime, daily)
        hour += 1
    # The first burst has nothing to compare with: its hour is booked as well.
    assert lifetime._state == 20.0
    assert lifetime._ledger_mark is not None

    clock.value += 60
    # The counter path dates the daily sensor with the real clock, which the
    # test's clock does not move.
    daily._last_date = DAY14
    _update(lifetime, daily)

    ledger_total = service.energy_ledger.lifetime("b2")
    assert ledger_total > 0
    assert lifetime._state == pytest.approx(20.0 + ledger_total - start)
    assert lifetime._ledger_ref == pytest.approx(ledger_total)
    assert lifetime._ledger_mark is None
    assert daily._state == pytest.approx(service.energy_ledger.daily("b2", DAY14))

    # Both follow the booked hours exactly from here on.
    at_switch = (lifetime._state, daily._state)
    more = 0.0
    for later in range(hour, hour + 3):
        more += _dau_hour(service, clock, rng, 14, later)["b2"]
        service.energy_ledger.mark_saved(service.energy_ledger.take_unsaved())
        clock.value += 60
        _update(lifetime, daily)
    assert lifetime._state - at_switch[0] == pytest.approx(more)
    assert daily._state - at_switch[1] == pytest.approx(more)
