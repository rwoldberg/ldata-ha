"""A panel switched to power×time keeps the energy before the switch (#130).

When the trust check stops trusting a panel's hardware counters, its sensors
hold the total of their last accepted counter reading. The readings that led
to the demotion were not accepted, and power×time used to start from nothing
at the switch, so the time in between (up to HW_COUNTER_DEMOTE_EVIDENCE polls)
was missing: about 0.4 kWh on a DAU at 7.5 kW.

A Daily sensor that counted by power×time kept its old counter baseline, and
used it again when it went back to the counters after a restart.
"""

import asyncio
import datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from homeassistant.core import State
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from custom_components.ldata import _reset_energy_entity, sensor
from custom_components.ldata.ldata_service import LDATAService

PANEL = "panel-1"
BREAKER_ID = "b1"
CT_ID = "ct-1"
START = 1_760_000_000.0
WATTS = 7500.0


@pytest.fixture
def clock(monkeypatch):
    """A wall clock and a monotonic clock, moved together by ``tick``."""
    now = SimpleNamespace(wall=START, mono=5_000.0)

    def tick(seconds: float) -> None:
        now.wall += seconds
        now.mono += seconds

    now.tick = tick
    monkeypatch.setattr("custom_components.ldata.ldata_service.time.time", lambda: now.wall)
    monkeypatch.setattr(sensor.time, "time", lambda: now.wall)
    monkeypatch.setattr(sensor.time, "monotonic", lambda: now.mono)
    monkeypatch.setattr(
        sensor.dt_util,
        "now",
        lambda: datetime.datetime.fromtimestamp(now.wall, datetime.timezone.utc),
    )
    return now


def _breaker(**overrides) -> dict:
    return {
        "id": BREAKER_ID,
        "name": "Dryer",
        "panel_id": PANEL,
        "poles": 2,
        "rating": 30,
        "position": 1,
        "power": WATTS,
        "consumption": 1000.0,
        "consumption1": 500.0,
        "consumption2": 500.0,
        **overrides,
    }


def _service() -> LDATAService:
    service = LDATAService("", "", None)
    service._panel_has_hw_counters[PANEL] = True
    return service


def _coordinator(service: LDATAService, data: dict) -> MagicMock:
    coordinator = MagicMock()
    coordinator.user = "test-user"
    coordinator.data = data
    coordinator.config_entry.options = {}
    coordinator._service = service
    coordinator.async_add_listener.return_value = MagicMock()
    return coordinator


def _lifetime(service: LDATAService, existing: dict):
    coordinator = _coordinator(service, {"breakers": {BREAKER_ID: existing}})
    entity = sensor.LDATABreakerEnergyUsageSensor(
        coordinator, dict(existing), sensor.SENSOR_TYPES[sensor.CONSUMPTION]
    )
    entity.entity_id = "sensor.dryer_consumption"
    entity.async_write_ha_state = lambda: None
    return entity


def _ct_lifetime(service: LDATAService, ct: dict):
    coordinator = _coordinator(service, {"cts": {CT_ID: ct}})
    entity = sensor.LDATAEnergyUsageSensor(
        coordinator, dict(ct), sensor.SENSOR_TYPES[sensor.CONSUMPTION]
    )
    entity.entity_id = "sensor.grid_consumption"
    entity.async_write_ha_state = lambda: None
    return entity


def _publish(entity, kwh: float) -> None:
    entity.coordinator.data["breakers"][BREAKER_ID]["consumption"] = kwh
    entity._state_update()


def _demote(clock, service, entity, *, poll_s: float = 60.0) -> float:
    """Feed decreasing counter readings until the panel is demoted; return when the last one came."""
    value = 1000.0
    while service.panel_has_hw_counters(PANEL):
        clock.tick(poll_s)
        value -= 100.0
        _publish(entity, value)
    return clock.mono


def _accepted_sensor(clock, service):
    """A breaker sensor that accepted a reading of 1000 kWh at 7.5 kW."""
    entity = _lifetime(service, _breaker())
    _publish(entity, 1000.0)
    assert entity._state == 1000.0
    return entity


def _kwh(watts: float, seconds: float) -> float:
    return watts * seconds / 3_600_000.0


# ── Breaker lifetime sensor ────────────────────────────────────────────


def test_the_time_since_the_last_accepted_reading_is_added_at_the_switch(clock) -> None:
    service = _service()
    entity = _accepted_sensor(clock, service)
    accepted_at = clock.mono
    _demote(clock, service, entity)
    assert entity._state == 1000.0  # frozen until the switch

    clock.tick(60)  # the first update after the demotion
    entity._state_update()

    assert entity._state == pytest.approx(1000.0 + _kwh(WATTS, clock.mono - accepted_at))
    assert entity._state > 1000.4  # the ~0.4 kWh that was lost on a DAU


def test_it_is_added_once(clock) -> None:
    service = _service()
    entity = _accepted_sensor(clock, service)
    _demote(clock, service, entity)
    clock.tick(60)
    entity._state_update()
    after_switch = entity._state

    clock.tick(30)
    entity._state_update()

    assert entity._state == pytest.approx(after_switch + _kwh(WATTS, 30))


def test_nothing_is_added_when_no_reading_was_accepted_this_run(clock) -> None:
    """A restart restores the total but not the stamp: there is no earlier reading to count from."""
    service = _service()
    service._panel_has_hw_counters[PANEL] = False
    entity = _lifetime(service, _breaker())
    entity._state = 1000.0
    entity._state_update()
    assert entity._state == 1000.0
    clock.tick(30)
    entity._state_update()
    assert entity._state == pytest.approx(1000.0 + _kwh(WATTS, 30))


def test_a_long_wait_adds_nothing(clock) -> None:
    """After more than the cap (an outage, a stopped hub) what the circuit drew is unknown."""
    service = _service()
    entity = _accepted_sensor(clock, service)
    service._panel_has_hw_counters[PANEL] = False
    clock.tick(sensor.PXT_CATCH_UP_MAX_SECS + 1)
    entity._state_update()
    assert entity._state == 1000.0


def test_the_step_is_bounded_by_what_the_breaker_could_carry(clock) -> None:
    service = _service()
    entity = _lifetime(service, _breaker(power=5_000_000.0))  # a glitch, 5 MW
    _publish(entity, 1000.0)
    service._panel_has_hw_counters[PANEL] = False
    clock.tick(600)
    entity._state_update()
    limit = service.max_plausible_energy_kwh(_breaker(), 600)
    assert 1000.0 < entity._state <= 1000.0 + limit


def test_the_mean_of_the_power_then_and_now_is_used(clock) -> None:
    service = _service()
    entity = _accepted_sensor(clock, service)  # 7500 W when accepted
    service._panel_has_hw_counters[PANEL] = False
    entity.coordinator.data["breakers"][BREAKER_ID]["power"] = 2500.0
    clock.tick(180)
    entity._state_update()
    assert entity._state == pytest.approx(1000.0 + _kwh(5000.0, 180))


def test_an_outage_drops_it(clock) -> None:
    service = _service()
    entity = _accepted_sensor(clock, service)
    service._panel_has_hw_counters[PANEL] = False
    entity.coordinator.data["panels"] = [{"id": PANEL, "connected": False}]
    clock.tick(60)
    entity._state_update()
    entity.coordinator.data["panels"] = [{"id": PANEL, "connected": True}]
    clock.tick(60)
    entity._state_update()
    assert entity._state == 1000.0  # the outage is not counted, and the clock starts afresh


def test_the_reset_action_drops_it(clock) -> None:
    service = _service()
    entity = _accepted_sensor(clock, service)
    _reset_energy_entity(entity, entity.entity_id)
    service._panel_has_hw_counters[PANEL] = False
    clock.tick(60)
    entity._state_update()
    assert entity._state == 1000.0


def test_following_the_ledger_drops_it(clock, monkeypatch) -> None:
    service = _service()
    entity = _accepted_sensor(clock, service)
    monkeypatch.setattr(entity, "_hourly_ledger", lambda: None)
    assert entity._counter_reading is not None
    ledger = MagicMock()
    ledger.lifetime.return_value = None
    monkeypatch.setattr(entity, "_hourly_ledger", lambda: ledger)
    clock.tick(60)
    entity._state_update()
    assert entity._counter_reading is None


def test_a_forced_value_is_stamped_for_the_catch_up(clock) -> None:
    service = _service()
    entity = _accepted_sensor(clock, service)
    entity._counter_reading = None
    entity._accept_next_value = True
    clock.tick(60)
    _publish(entity, 2000.0)
    assert entity._counter_reading is not None


# ── CT lifetime sensor ─────────────────────────────────────────────────


def test_a_ct_adds_the_time_since_its_last_accepted_reading(clock) -> None:
    service = _service()
    ct = {"id": CT_ID, "panel_id": PANEL, "name": "Grid", "channel": 1, "power": WATTS, "consumption": 500.0}
    entity = _ct_lifetime(service, ct)
    entity._state_update()
    assert entity._state == 500.0
    accepted_at = clock.mono

    service._panel_has_hw_counters[PANEL] = False
    clock.tick(900)  # three CT polls
    entity._state_update()

    assert entity._state == pytest.approx(500.0 + _kwh(WATTS, clock.mono - accepted_at))


def test_a_ct_with_a_gap_over_the_cap_adds_nothing(clock) -> None:
    service = _service()
    ct = {"id": CT_ID, "panel_id": PANEL, "name": "Grid", "channel": 1, "power": WATTS, "consumption": 500.0}
    entity = _ct_lifetime(service, ct)
    entity._state_update()
    service._panel_has_hw_counters[PANEL] = False
    clock.tick(sensor.PXT_CATCH_UP_MAX_SECS + 1)
    entity._state_update()
    assert entity._state == 500.0


# ── Daily sensors: the baseline belongs to the counters ────────────────


def _daily(service: LDATAService, breaker: dict):
    coordinator = _coordinator(service, {"breakers": {BREAKER_ID: breaker}})
    entity = sensor.LDATADailyUsageSensor(coordinator, dict(breaker), False, PANEL)
    entity.entity_id = "sensor.dryer_daily"
    entity.async_write_ha_state = lambda: None
    return entity


def _restart(entity, state: State, monkeypatch) -> None:
    entity.hass = MagicMock()
    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", AsyncMock())
    entity.async_get_last_state = AsyncMock(return_value=state)
    entity.async_get_last_extra_data = AsyncMock(return_value=None)
    asyncio.run(entity.async_added_to_hass())


def test_the_baseline_is_dropped_while_the_sensor_counts_by_power_x_time(clock) -> None:
    service = _service()
    entity = _daily(service, _breaker(consumption=500.0))
    entity._state_update()
    assert entity._use_hw_counters is True and entity._midnight_baseline is not None

    service._panel_has_hw_counters[PANEL] = False
    clock.tick(60)
    entity._state_update()

    assert entity._use_hw_counters is False
    assert entity._midnight_baseline is None
    assert entity.extra_state_attributes["midnight_baseline"] is None


def test_going_back_to_the_counters_after_a_restart_keeps_todays_total(clock, monkeypatch) -> None:
    """The counters kept counting while the sensor ran on power×time: yesterday's baseline would add 400 kWh."""
    service = _service()
    today = sensor.dt_util.now().date()
    saved = State(
        "sensor.dryer_daily",
        "3.5",
        {
            "midnight_baseline": 500.0,  # from the counters, hours or a day ago
            "last_date": today.isoformat(),
            "use_hw_counters": False,
            "energy_key": "consumption",
        },
    )
    entity = _daily(service, _breaker(consumption=900.0))
    _restart(entity, saved, monkeypatch)
    entity._state_update()  # the panel is trusted again after the restart: the counters are used

    assert entity._use_hw_counters is True
    assert entity._state == pytest.approx(3.5)

    clock.tick(60)
    entity.coordinator.data["breakers"][BREAKER_ID]["consumption"] = 900.5
    entity._state_update()
    assert entity._state == pytest.approx(4.0)


def test_a_baseline_saved_while_on_the_counters_is_kept(clock, monkeypatch) -> None:
    service = _service()
    today = sensor.dt_util.now().date()
    saved = State(
        "sensor.dryer_daily",
        "3.5",
        {
            "midnight_baseline": 896.5,
            "last_date": today.isoformat(),
            "use_hw_counters": True,
            "energy_key": "consumption",
        },
    )
    entity = _daily(service, _breaker(consumption=900.0))
    _restart(entity, saved, monkeypatch)
    assert entity._midnight_baseline == 896.5
    entity._state_update()
    assert entity._state == pytest.approx(3.5)


def test_the_ct_daily_sensor_drops_its_baseline_too(clock, monkeypatch) -> None:
    service = _service()
    ct = {"id": CT_ID, "panel_id": PANEL, "name": "Grid", "channel": 1, "power": 120.0, "consumption": 500.0}
    coordinator = _coordinator(service, {"cts": {CT_ID: ct}})
    entity = sensor.LDATACTDailyUsageSensor(coordinator, dict(ct))
    entity.entity_id = "sensor.grid_daily"
    entity.async_write_ha_state = lambda: None
    entity._state_update()
    assert entity._midnight_baseline is not None

    service._panel_has_hw_counters[PANEL] = False
    clock.tick(60)
    entity._state_update()
    assert entity._midnight_baseline is None

    today = sensor.dt_util.now().date()
    saved = State(
        "sensor.grid_daily",
        "2.0",
        {"midnight_baseline": 100.0, "last_date": today.isoformat(), "use_hw_counters": False},
    )
    restarted = sensor.LDATACTDailyUsageSensor(_coordinator(service, {"cts": {CT_ID: ct}}), dict(ct))
    restarted.entity_id = "sensor.grid_daily"
    restarted.async_write_ha_state = lambda: None
    _restart(restarted, saved, monkeypatch)
    assert restarted._midnight_baseline is None


# ── Daily sensors: the same catch-up ───────────────────────────────────


def _daily_on_counters(clock, service, *, panel_total: bool = False):
    """A Daily sensor that started the day on the counters at 500 kWh and 7.5 kW."""
    breaker = _breaker(consumption=500.0)
    coordinator = _coordinator(service, {"breakers": {BREAKER_ID: breaker}})
    entity = sensor.LDATADailyUsageSensor(coordinator, dict(breaker), panel_total, PANEL)
    entity.entity_id = "sensor.panel_daily" if panel_total else "sensor.dryer_daily"
    entity.async_write_ha_state = lambda: None
    entity._state_update()
    clock.tick(60)
    coordinator.data["breakers"][BREAKER_ID]["consumption"] = 500.125
    entity._state_update()  # the counters moved the state: 0.125 kWh
    assert entity._use_hw_counters is True
    assert entity._state == pytest.approx(0.125)
    return entity


@pytest.mark.parametrize("panel_total", [False, True])
def test_a_daily_sensor_adds_the_time_since_the_counters_last_moved_it(clock, panel_total) -> None:
    service = _service()
    entity = _daily_on_counters(clock, service, panel_total=panel_total)

    service._panel_has_hw_counters[PANEL] = False
    clock.tick(180)
    entity._state_update()

    assert entity._use_hw_counters is False
    assert entity._state == pytest.approx(0.125 + _kwh(WATTS, 180))


def test_a_daily_sensor_adds_it_once(clock) -> None:
    service = _service()
    entity = _daily_on_counters(clock, service)
    service._panel_has_hw_counters[PANEL] = False
    clock.tick(180)
    entity._state_update()
    after_switch = entity._state
    clock.tick(30)
    entity._state_update()
    assert entity._state == pytest.approx(after_switch + _kwh(WATTS, 30))


def test_a_daily_sensor_adds_nothing_across_midnight(clock) -> None:
    service = _service()
    entity = _daily_on_counters(clock, service)
    service._panel_has_hw_counters[PANEL] = False
    clock.tick(86_400)  # the next day: yesterday's reading is not today's energy
    entity._state_update()
    assert entity._state == 0.0


def test_a_daily_sensor_adds_nothing_after_a_long_wait(clock) -> None:
    service = _service()
    entity = _daily_on_counters(clock, service)
    service._panel_has_hw_counters[PANEL] = False
    clock.tick(sensor.PXT_CATCH_UP_MAX_SECS + 1)
    entity._state_update()
    assert entity._state == pytest.approx(0.125)


def test_a_daily_sensor_drops_it_in_an_outage(clock) -> None:
    service = _service()
    entity = _daily_on_counters(clock, service)
    service._panel_has_hw_counters[PANEL] = False
    entity.coordinator.data["panels"] = [{"id": PANEL, "connected": False}]
    clock.tick(60)
    entity._state_update()
    entity.coordinator.data["panels"] = [{"id": PANEL, "connected": True}]
    clock.tick(60)
    entity._state_update()
    assert entity._state == pytest.approx(0.125)


def test_a_ct_daily_sensor_adds_the_time_since_the_counters_last_moved_it(clock) -> None:
    service = _service()
    ct = {"id": CT_ID, "panel_id": PANEL, "name": "Grid", "channel": 1, "power": WATTS, "consumption": 500.0}
    coordinator = _coordinator(service, {"cts": {CT_ID: ct}})
    entity = sensor.LDATACTDailyUsageSensor(coordinator, dict(ct))
    entity.entity_id = "sensor.grid_daily"
    entity.async_write_ha_state = lambda: None
    entity._state_update()
    clock.tick(300)
    coordinator.data["cts"][CT_ID]["consumption"] = 500.625
    entity._state_update()
    assert entity._state == pytest.approx(0.625)

    service._panel_has_hw_counters[PANEL] = False
    clock.tick(600)
    entity._state_update()

    assert entity._use_hw_counters is False
    assert entity._state == pytest.approx(0.625 + _kwh(WATTS, 600))


# ── Restore before the first update ────────────────────────────────────


def _restore_order_cases(service):
    breaker = _breaker()
    ct = {"id": CT_ID, "panel_id": PANEL, "name": "Grid", "channel": 1, "power": 0.0, "consumption": 500.0}
    lifetime = _lifetime(service, breaker)
    ct_lifetime = _ct_lifetime(service, ct)
    daily = sensor.LDATADailyUsageSensor(
        _coordinator(service, {"breakers": {BREAKER_ID: breaker}}), dict(breaker), False, PANEL
    )
    ct_daily = sensor.LDATACTDailyUsageSensor(_coordinator(service, {"cts": {CT_ID: ct}}), dict(ct))
    return {
        "breaker lifetime": lifetime,
        "ct lifetime": ct_lifetime,
        "breaker daily": daily,
        "ct daily": ct_daily,
    }


@pytest.mark.parametrize("which", ["breaker lifetime", "ct lifetime", "breaker daily", "ct daily"])
def test_the_state_is_restored_before_anything_else_runs(clock, monkeypatch, which) -> None:
    """The first update runs after the base class is added; it must find the restored state."""
    entity = _restore_order_cases(_service())[which]
    entity.entity_id = "sensor.x"
    writes = []
    entity.async_write_ha_state = lambda: writes.append(entity._state)
    seen = []

    async def base_added(self_entity):
        seen.append(self_entity._state)

    monkeypatch.setattr(CoordinatorEntity, "async_added_to_hass", base_added)
    entity.hass = MagicMock()
    entity.async_get_last_state = AsyncMock(return_value=State("sensor.x", "42.5", {"last_date": "2025-10-09"}))
    entity.async_get_last_extra_data = AsyncMock(return_value=None)

    asyncio.run(entity.async_added_to_hass())

    assert seen == [pytest.approx(42.5)]  # restored before the base class ran
    # The first update writes, but never the state it had before the restore.
    assert all(w == pytest.approx(42.5) for w in writes), writes
