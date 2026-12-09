"""A panel's switch to the ledger does not lose the hours the ledger booked before it.

The ledger books every hourly delta from the start, also while a panel is
still undecided and its sensors follow the lifetime counter path. That path
reads a DAU's hourly deltas as counters: after a restored lifetime value of
more than 1 kWh it drops the small values as bandwidth-toggle transients and
rejects a lifetime-sized one as a decrease, so the state can stay frozen
(2026-11-24, a second DAU: 12.5 h until the switch, 8.3 kWh missing from the
lifetime statistics, added back by hand). Power×time, once the counters are no
longer trusted, counts again but not the hours before. At the switch the
sensors now add what the ledger booked that they had not counted.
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

from custom_components.ldata import _reset_energy_entity, sensor
from custom_components.ldata.const import ENERGY_TRACKING_MODE
from custom_components.ldata.ldata_energy import LDATAEnergyLedger
from tests.test_ldata_energy_mode import (  # noqa: F401  (fixtures)
    PANEL,
    _dau_hour,
    _dau_service,
    _pacific_time,
    _sensors,
    _ts,
    _update,
    _ws_energy,
    clock,
)
from tests.test_ldata_hourly_energy import (  # noqa: F401  (fixtures)
    BREAKER,
    _Coordinator,
    _daily_sensor,
    sensor_clock,
)

DAY14 = datetime.date(2026, 10, 14)


def _stub_service(ledger: LDATAEnergyLedger, mode: dict, pending: bool = True):
    """A service whose panel is on the ledger once ``mode["hourly"]`` is set."""
    return SimpleNamespace(
        energy_ledger=ledger,
        panel_uses_hourly_energy=lambda panel_id: mode["hourly"],
        panel_ledger_pending=lambda panel_id: pending and not mode["hourly"],
        panel_has_hw_counters=lambda panel_id: False,
    )


def _lifetime(ledger, mode, pending: bool = True):
    coordinator = _Coordinator(_stub_service(ledger, mode, pending), {"tech": dict(BREAKER)})
    entity = sensor.LDATABreakerEnergyUsageSensor(
        coordinator, dict(BREAKER), sensor.SENSOR_TYPES[sensor.CONSUMPTION]
    )
    entity.async_write_ha_state = MagicMock()
    return entity


def _book(ledger, hour: int, kwh: float, rating: int = 15) -> None:
    ledger.apply("tech", rating, {"1": kwh}, _ts(14, hour, 0, 29), "WS")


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
    assert entity.extra_state_attributes["ledger_mark_state"] == 20.0

    mode["hourly"] = True
    del entity._update_from_source
    _book(ledger, 13, 0.25)
    sensor_clock.value = _ts(14, 13, 5)
    entity._state_update()

    assert entity._state == pytest.approx(20.0 + 0.4 + 0.1 + 3.0 + 0.25)
    assert entity._ledger_ref == pytest.approx(3.75)
    assert entity._ledger_anchor is None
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
    # The starting point stays where it was.
    assert entity._ledger_anchor == (0.0, 5.0)

    # Frozen again, the ledger books two more hours.
    _frozen_state_on_the_counter_path(entity)
    _book(ledger, 12, 0.5)
    _book(ledger, 13, 0.25)
    sensor_clock.value = _ts(14, 13, 5)
    entity._state_update()
    mode["hourly"] = True
    del entity._update_from_source
    entity._state_update()
    # 2.25 kWh booked, 0.8 of it counted already: the state grew by 2.25 in all.
    assert entity._state == pytest.approx(5.0 + 2.25)


def test_hours_missed_before_power_x_time_took_over_are_added(sensor_clock) -> None:  # noqa: F811
    """The second DAU's timeline: frozen, then power×time from 09:02, then the switch."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    entity._state = 307.86
    sensor_clock.value = _ts(14, 0, 31)
    _frozen_state_on_the_counter_path(entity)
    entity._state_update()
    _book(ledger, 9, 7.0, rating=50)
    sensor_clock.value = _ts(14, 9, 1)
    entity._state_update()

    # Power×time counts 6 kWh of the charging in the next hour.
    for minute, value in [(4, 307.98), (30, 310.98), (59, 313.86)]:
        _counter_path_accepts(entity, value)
        sensor_clock.value = _ts(14, 9, minute)
        entity._state_update()

    _book(ledger, 10, 6.4, rating=50)
    mode["hourly"] = True
    del entity._update_from_source
    sensor_clock.value = _ts(14, 10, 1)
    entity._state_update()
    # All 13.4 kWh the ledger booked, none of it twice.
    assert entity._state == pytest.approx(307.86 + 7.0 + 6.4)


def test_a_state_that_was_never_frozen_gets_no_credit(sensor_clock) -> None:  # noqa: F811
    """A state that counted everything the ledger booked is up to date at the switch."""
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
    assert entity._ledger_anchor is None


def test_a_panel_detection_cannot_move_keeps_no_mark(sensor_clock) -> None:  # noqa: F811
    """WHEMS panels, and LDATA panels with the mode set to lifetime counter."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode, pending=False)
    entity._state = 5.0
    entity._ledger_anchor = (0.0, 4.0)  # Left from before the mode was changed.
    sensor_clock.value = _ts(14, 9, 10)
    _counter_path_accepts(entity, 5.5)
    entity._state_update()
    assert entity._ledger_anchor is None
    assert "ledger_mark" not in entity.extra_state_attributes


def test_a_manual_reset_starts_the_catch_up_over(sensor_clock) -> None:  # noqa: F811
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    entity._state = 20.0
    sensor_clock.value = _ts(14, 9, 10)
    _frozen_state_on_the_counter_path(entity)
    entity._state_update()
    _book(ledger, 10, 0.4)
    _reset_energy_entity(entity, "sensor.tech_energy")
    assert entity._ledger_anchor is None
    _counter_path_accepts(entity, 2.0)
    sensor_clock.value = _ts(14, 10, 5)
    entity._state_update()
    assert entity._ledger_anchor == (pytest.approx(0.4), 2.0)


def test_only_an_undecided_ldata_panel_in_auto_mode_is_pending(clock) -> None:  # noqa: F811
    service = _dau_service(clock)
    assert service.panel_ledger_pending(PANEL) is True
    assert service.panel_ledger_pending("some-whems-panel") is False
    for option in ("counter", "hourly"):
        service.entry.options = {ENERGY_TRACKING_MODE: option}
        assert service.panel_ledger_pending(PANEL) is False
    service.entry.options = {}
    service.energy_ledger.set_panel_mode(PANEL, "hourly")
    assert service.panel_ledger_pending(PANEL) is False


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
    assert restarted._ledger_anchor == (0.0, 20.0)

    _frozen_state_on_the_counter_path(restarted)
    _book(ledger, 12, 0.25)
    sensor_clock.value = _ts(14, 12, 5)
    restarted._state_update()
    mode["hourly"] = True
    del restarted._update_from_source
    restarted._state_update()
    # The hours before the restart count too.
    assert restarted._state == pytest.approx(21.25)


def test_a_state_recorded_as_unknown_takes_its_reference_from_the_first_update(sensor_clock, monkeypatch) -> None:  # noqa: F811
    """An unknown state has nothing to restore: stored references are not used."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": True}
    _book(ledger, 10, 1.0)
    entity = _lifetime(ledger, mode)
    entity.hass = MagicMock()
    state = State("sensor.tech_energy", "unknown", {"ledger_ref": 0.2, "ledger_mark": 0.1, "ledger_mark_state": 5.0})
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    entity.async_get_last_state = AsyncMock(return_value=state)
    entity.async_get_last_extra_data = AsyncMock(return_value=None)
    sensor_clock.value = _ts(14, 10, 5)
    # Restores, then runs the first update, as in Home Assistant.
    asyncio.run(entity.async_added_to_hass())
    assert (entity._state, entity._ledger_ref) == (pytest.approx(1.0), pytest.approx(1.0))
    assert entity._ledger_anchor is None

    _book(ledger, 11, 0.5)
    sensor_clock.value = _ts(14, 11, 5)
    entity._state_update()
    # Only the new hour; the stale reference of 0.2 would add 1.3.
    assert entity._state == pytest.approx(1.5)


def test_a_state_recorded_as_unknown_takes_its_anchor_from_the_first_update(sensor_clock, monkeypatch) -> None:  # noqa: F811
    """A stored anchor's state is not the first update's state: it is not restored."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    _book(ledger, 9, 0.4)
    entity = _lifetime(ledger, mode)
    entity.hass = MagicMock()
    state = State("sensor.tech_energy", "unknown", {"ledger_mark": 0.0, "ledger_mark_state": 100.0})
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    entity.async_get_last_state = AsyncMock(return_value=state)
    entity.async_get_last_extra_data = AsyncMock(return_value=None)
    _counter_path_accepts(entity, 20.0)
    sensor_clock.value = _ts(14, 9, 10)
    # Restores, then runs the first update, as in Home Assistant.
    asyncio.run(entity.async_added_to_hass())
    assert entity._state == 20.0
    assert entity._ledger_anchor is not None and entity._ledger_anchor[1] == 20.0


def test_the_last_accepted_reading_time_survives_a_restart(monkeypatch) -> None:
    """The plausibility guard measures from the last accepted reading, not the last write."""
    ledger = LDATAEnergyLedger()
    entity = _lifetime(ledger, {"hourly": False})
    entity._state = 20.0
    entity._last_accepted_ts = 1_000.0
    extra = entity.extra_restore_state_data
    assert extra is not None and extra.as_dict()["accepted_ts"] == 1_000.0

    restarted = _lifetime(ledger, {"hourly": False})
    restarted.hass = MagicMock()
    state = State("sensor.tech_energy", "20.0", {})  # last_updated: now, a later write.
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    restarted.async_get_last_state = AsyncMock(return_value=state)
    restarted.async_get_last_extra_data = AsyncMock(return_value=extra)
    asyncio.run(restarted.async_added_to_hass())
    assert restarted._last_accepted_ts == 1_000.0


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
    start, start_state = lifetime._ledger_anchor
    assert start == pytest.approx(service.energy_ledger.lifetime("b2"))
    assert start_state == 20.0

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
    assert lifetime._ledger_anchor == (start, 20.0)

    clock.value += 60
    # The counter path dates the daily sensor with the real clock, which the
    # test's clock does not move.
    daily._last_date = DAY14
    _update(lifetime, daily)

    ledger_total = service.energy_ledger.lifetime("b2")
    assert ledger_total > 0
    assert lifetime._state == pytest.approx(20.0 + ledger_total - start)
    assert lifetime._ledger_ref == pytest.approx(ledger_total)
    assert lifetime._ledger_anchor is None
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


def test_switch_after_the_counters_lose_trust_on_the_service(clock, monkeypatch) -> None:  # noqa: F811
    """The second DAU's timeline on the real counter path, trust check and power×time."""
    monkeypatch.setattr(sensor.time, "monotonic", lambda: clock.value)
    service = _dau_service(clock)
    lifetime, daily = _sensors(service, "b2")
    lifetime._state = 307.86
    _update(lifetime, daily)
    start, _ = lifetime._ledger_anchor

    def burst(hour: int, kwh: float) -> None:
        clock.value = _ts(14, hour, 0, 36)
        _ws_energy(service, "b2", kwh)
        service.energy_ledger.mark_saved(service.energy_ledger.take_unsaved())

    # Overnight: small values, which the counter path drops.
    for hour in range(10, 14):
        burst(hour, 0.6)
        _update(lifetime, daily)
    assert lifetime._state == 307.86

    # A large hour: rejected as a decrease until the counters are demoted.
    burst(14, 3.5)
    for _ in range(3):
        clock.value += 60
        _update(lifetime, daily)
    assert service.panel_has_hw_counters(PANEL) is False
    # Power×time (1 kW) counts from here, one update a minute for an hour.
    for _ in range(60):
        clock.value += 60
        _update(lifetime, daily)
    counted = lifetime._state - 307.86
    assert 0.9 < counted < 1.1
    assert service.panel_uses_hourly_energy(PANEL) is False

    burst(16, 1.0)
    service._switch_panel_to_hourly(PANEL, "test")
    clock.value += 60
    _update(lifetime, daily)
    booked = service.energy_ledger.lifetime("b2") - start
    assert booked == pytest.approx(4 * 0.6 + 3.5 + 1.0)
    assert lifetime._state == pytest.approx(307.86 + booked)


# ── What the last written state carries ───────────────────────────────


def _record_writes(entity) -> list:
    """Keep what Home Assistant would store: the state as last written."""
    written: list = []
    entity.async_write_ha_state = lambda: written.append(
        State("sensor.tech_energy", str(entity.native_value), dict(entity.extra_state_attributes))
    )
    return written


def _restart(state: State, ledger, mode, monkeypatch, pending: bool = True):
    """Return a new sensor restored from ``state``, as after a restart."""
    restarted = _lifetime(ledger, mode, pending)
    restarted.hass = MagicMock()
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    restarted.async_get_last_state = AsyncMock(return_value=state)
    restarted.async_get_last_extra_data = AsyncMock(return_value=None)
    asyncio.run(restarted.async_added_to_hass())
    return restarted


def test_the_anchor_reaches_the_stored_state_while_the_counter_path_is_frozen(sensor_clock, monkeypatch) -> None:  # noqa: F811
    """The frozen counter path writes nothing, so the anchor is written when it is set."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    written = _record_writes(entity)
    entity._state = 20.0
    _frozen_state_on_the_counter_path(entity)
    sensor_clock.value = _ts(14, 9, 10)
    entity._state_update()
    assert len(written) == 1
    assert written[-1].attributes["ledger_mark"] == 0.0

    for hour, kwh in [(10, 0.4), (11, 0.6)]:
        _book(ledger, hour, kwh)
        sensor_clock.value = _ts(14, hour, 5)
        entity._state_update()
    assert len(written) == 1  # Nothing changed in the state: no more writes.

    # A restart two hours in: Home Assistant stores the last written state.
    restarted = _restart(written[-1], ledger, mode, monkeypatch)
    assert restarted._state == 20.0
    assert restarted._ledger_anchor == (0.0, 20.0)

    _frozen_state_on_the_counter_path(restarted)
    _book(ledger, 12, 0.25)
    sensor_clock.value = _ts(14, 12, 5)
    restarted._state_update()
    mode["hourly"] = True
    del restarted._update_from_source
    restarted._state_update()
    assert restarted._state == pytest.approx(21.25)  # The hours before the restart count.


def test_dropping_the_anchor_is_written_too(sensor_clock) -> None:  # noqa: F811
    """A stored anchor must not outlive the panel's ability to switch."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode, pending=False)  # Energy tracking mode: Lifetime counter.
    written = _record_writes(entity)
    entity._state = 20.0
    entity._ledger_anchor = (0.0, 20.0)
    _frozen_state_on_the_counter_path(entity)
    sensor_clock.value = _ts(14, 9, 10)
    entity._state_update()
    assert entity._ledger_anchor is None
    assert len(written) == 1
    assert "ledger_mark" not in written[-1].attributes


def test_a_ledger_that_started_over_credits_what_it_booked_since(sensor_clock) -> None:  # noqa: F811
    """Its store was moved aside, or a key changed: the total is below the anchor's."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    for hour, kwh in [(8, 3.0), (9, 2.0)]:
        _book(ledger, hour, kwh)
    entity._state = 20.0
    _frozen_state_on_the_counter_path(entity)
    sensor_clock.value = _ts(14, 9, 10)
    entity._state_update()
    assert entity._ledger_anchor == (pytest.approx(5.0), 20.0)

    fresh = LDATAEnergyLedger()
    entity.coordinator._service.energy_ledger = fresh
    ledger = fresh
    for hour, kwh in [(10, 1.0), (11, 0.5)]:
        _book(ledger, hour, kwh)
        sensor_clock.value = _ts(14, hour, 5)
        entity._state_update()

    mode["hourly"] = True
    del entity._update_from_source
    sensor_clock.value = _ts(14, 12, 5)
    entity._state_update()
    # A total of 1.5 against an anchor of 5.0: the 1.5 is credited, not lost.
    assert entity._state == pytest.approx(21.5)
    assert entity._ledger_ref == pytest.approx(1.5)


def test_a_stored_anchor_is_dropped_by_the_first_update_when_the_panel_cannot_switch(sensor_clock, monkeypatch) -> None:  # noqa: F811
    """Energy tracking mode Lifetime counter: the ledger booked nothing for the sensor to add."""
    state = State("sensor.tech_energy", "20.0", {"ledger_mark": 0.0, "ledger_mark_state": 20.0})
    ledger = LDATAEnergyLedger()
    for hour, kwh in [(8, 3.0), (9, 2.0)]:
        _book(ledger, hour, kwh)
    mode = {"hourly": False}
    restarted = _lifetime(ledger, mode, pending=False)
    written = _record_writes(restarted)
    restarted.hass = MagicMock()
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    restarted.async_get_last_state = AsyncMock(return_value=state)
    restarted.async_get_last_extra_data = AsyncMock(return_value=None)
    sensor_clock.value = _ts(14, 9, 10)
    asyncio.run(restarted.async_added_to_hass())
    # The first update (run by async_added_to_hass) dropped it, and wrote that.
    assert restarted._state == 20.0
    assert restarted._ledger_anchor is None
    assert written and "ledger_mark" not in written[-1].attributes

    # Back to Auto: a new anchor, from the ledger's total now.
    restarted.coordinator._service.panel_ledger_pending = lambda panel_id: not mode["hourly"]
    _frozen_state_on_the_counter_path(restarted)
    for hour, kwh in [(10, 1.0), (11, 0.5)]:
        _book(ledger, hour, kwh)
    sensor_clock.value = _ts(14, 11, 5)
    restarted._state_update()
    assert restarted._ledger_anchor == (pytest.approx(6.5), 20.0)

    _book(ledger, 12, 0.25)
    mode["hourly"] = True
    del restarted._update_from_source
    sensor_clock.value = _ts(14, 12, 5)
    restarted._state_update()
    # Only the hour booked since; the stale anchor would add 6.75.
    assert restarted._state == pytest.approx(20.25)


def test_an_anchor_set_in_an_update_that_moves_the_state_is_written(sensor_clock) -> None:  # noqa: F811
    """The counter path writes before the anchor is noted: the update's one write carries it."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    written = _record_writes(entity)
    for hour, kwh in [(8, 3.0), (9, 2.0)]:
        _book(ledger, hour, kwh)
    entity._state = 20.0

    def accept_and_write() -> None:
        entity._state = 21.3
        entity._write_state()  # As the counter path does, before the anchor is noted.

    entity._update_from_source = accept_and_write
    sensor_clock.value = _ts(14, 9, 10)
    entity._state_update()
    assert len(written) == 1
    assert written[-1].attributes["ledger_mark"] == pytest.approx(5.0)
    assert written[-1].attributes["ledger_mark_state"] == pytest.approx(21.3)


def test_a_failing_update_still_writes_what_it_changed(sensor_clock) -> None:  # noqa: F811
    """The exception is raised, and the state it changed before is written."""
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    entity = _lifetime(ledger, mode)
    written = _record_writes(entity)
    entity._state = 20.0

    def accept_write_and_fail() -> None:
        entity._state = 21.3
        entity._write_state()
        raise RuntimeError("boom")

    entity._update_from_source = accept_write_and_fail
    with pytest.raises(RuntimeError):
        entity._state_update()
    assert [float(s.state) for s in written] == [21.3]

    # Writes outside an update are not deferred.
    entity._write_state()
    assert len(written) == 2


def test_a_failing_write_after_a_failing_update_raises_the_updates_error(sensor_clock) -> None:  # noqa: F811
    """The update's own exception is the one raised."""
    ledger = LDATAEnergyLedger()
    entity = _lifetime(ledger, {"hourly": False})
    entity._state = 20.0

    def write_fails() -> None:
        raise AttributeError("hass is None")

    entity.async_write_ha_state = write_fails

    def accept_write_and_fail() -> None:
        entity._state = 21.3
        entity._write_state()
        raise RuntimeError("boom")

    entity._update_from_source = accept_write_and_fail
    with pytest.raises(RuntimeError, match="boom"):
        entity._state_update()


def test_any_move_of_the_state_is_when_it_was_last_accepted(sensor_clock, monkeypatch) -> None:  # noqa: F811
    """Power×time and the ledger move the state too: the plausibility guard measures from then."""
    ledger = LDATAEnergyLedger()
    entity = _lifetime(ledger, {"hourly": False})
    _record_writes(entity)
    entity._state = 300.0
    entity._last_accepted_ts = 1_000.0
    monkeypatch.setattr("custom_components.ldata.sensor.time.time", lambda: 5_000.0)
    _counter_path_accepts(entity, 330.0)  # Stands for any source that moves the state.
    entity._state_update()
    assert entity._last_accepted_ts == 5_000.0

    _frozen_state_on_the_counter_path(entity)
    monkeypatch.setattr("custom_components.ldata.sensor.time.time", lambda: 9_000.0)
    entity._state_update()
    assert entity._last_accepted_ts == 5_000.0  # A write that does not move the state does not count.


def test_the_first_state_written_after_a_restart_is_the_restored_one(sensor_clock, monkeypatch) -> None:  # noqa: F811
    """The first update runs after the restore, so it works from the restored state."""
    state = State("sensor.tech_energy", "20.0", {})
    ledger = LDATAEnergyLedger()
    mode = {"hourly": False}
    restarted = _lifetime(ledger, mode)
    written = _record_writes(restarted)
    restarted.hass = MagicMock()
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    restarted.async_get_last_state = AsyncMock(return_value=state)
    restarted.async_get_last_extra_data = AsyncMock(return_value=None)
    sensor_clock.value = _ts(14, 9, 10)
    asyncio.run(restarted.async_added_to_hass())
    # The first update sets the anchor, so it writes once.
    assert [float(s.state) for s in written] == [20.0]
    assert written[0].attributes["ledger_mark_state"] == 20.0


def test_a_restart_keeps_the_exact_state(monkeypatch) -> None:
    """The recorded state is rounded; the exact one saved with it is restored."""
    ledger = LDATAEnergyLedger()
    entity = _lifetime(ledger, {"hourly": False})
    entity._state = 20.004
    entity._last_accepted_ts = 1_000.0
    extra = entity.extra_restore_state_data
    restarted = _lifetime(ledger, {"hourly": False})
    restarted.hass = MagicMock()
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    restarted.async_get_last_state = AsyncMock(return_value=State("sensor.tech_energy", "20.0", {}))
    restarted.async_get_last_extra_data = AsyncMock(return_value=extra)
    asyncio.run(restarted.async_added_to_hass())
    assert restarted._state == 20.004

    # The recorded state is in the display unit (Wh here); the saved one is kWh.
    other = _lifetime(ledger, {"hourly": False})
    other.hass = MagicMock()
    other.async_get_last_state = AsyncMock(
        return_value=State("sensor.tech_energy", "20000.0", {"unit_of_measurement": "Wh"})
    )
    other.async_get_last_extra_data = AsyncMock(return_value=extra)
    asyncio.run(other.async_added_to_hass())
    assert other._state == 20.004

    # A state set by hand (developer tools) differs from the saved one: it is kept.
    edited = _lifetime(ledger, {"hourly": False})
    edited.hass = MagicMock()
    edited.async_get_last_state = AsyncMock(return_value=State("sensor.tech_energy", "1234.0", {}))
    edited.async_get_last_extra_data = AsyncMock(return_value=extra)
    asyncio.run(edited.async_added_to_hass())
    assert edited._state == 1234.0
    # The guard's clock is the hand-set state's, not the saved one's.
    assert edited._last_accepted_ts > 1_000.0

    # Data saved before this version: only the recorded state, in Wh.
    upgraded = _lifetime(ledger, {"hourly": False})
    upgraded.hass = MagicMock()
    upgraded.async_get_last_state = AsyncMock(
        return_value=State("sensor.tech_energy", "5000000.0", {"unit_of_measurement": "Wh"})
    )
    upgraded.async_get_last_extra_data = AsyncMock(return_value=None)
    asyncio.run(upgraded.async_added_to_hass())
    assert upgraded._state == 5000.0


def test_dropping_the_ledger_reference_is_written(sensor_clock) -> None:  # noqa: F811
    """A sensor that stops following the ledger writes it, also with a frozen state."""
    ledger = LDATAEnergyLedger()
    entity = _lifetime(ledger, {"hourly": False}, pending=False)  # Lifetime counter: no anchor either.
    written = _record_writes(entity)
    entity._state = 20.0
    entity._ledger_ref = 5.0

    def drop_the_reference() -> None:
        entity._ledger_ref = None  # As the counter path does when the ledger no longer applies.

    entity._update_from_source = drop_the_reference
    entity._state_update()
    assert len(written) == 1
    assert "ledger_ref" not in written[-1].attributes


def test_an_accepted_reading_equal_to_the_state_restarts_the_guards_clock(monkeypatch) -> None:
    """An idle breaker's stable readings keep the plausibility guard's window short."""
    ledger = LDATAEnergyLedger()
    entity = _lifetime(ledger, {"hourly": False}, pending=False)
    _record_writes(entity)
    entity._use_pxt_mode = lambda: False
    entity._source_offline = lambda data: False
    entity._state = 500.0
    entity._last_accepted_ts = 1_000.0
    monkeypatch.setattr("custom_components.ldata.sensor.time.time", lambda: 5_000.0)
    entity.coordinator.data = {"breakers": {entity.breaker_data["id"]: {**entity.breaker_data, "consumption": 500.0}}}
    entity._state_update()
    assert entity._state == 500.0
    assert entity._last_accepted_ts == 5_000.0



def test_a_full_reset_clears_a_held_spike() -> None:
    """The reading accepted after reset_energy_baseline drops a spike held before it."""
    ledger = LDATAEnergyLedger()
    entity = _lifetime(ledger, {"hourly": False}, pending=False)
    _record_writes(entity)
    entity._use_pxt_mode = lambda: False
    entity._source_offline = lambda data: False
    entity._state = 500.0
    entity._pending_state = 900.0
    entity._accept_next_value = True
    entity.coordinator.data = {"breakers": {entity.breaker_data["id"]: {**entity.breaker_data, "consumption": 510.0}}}
    entity._state_update()
    assert entity._state == 510.0
    assert entity._pending_state is None
