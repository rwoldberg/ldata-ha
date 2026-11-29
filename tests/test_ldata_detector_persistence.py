"""The hourly-delta detector's evidence is stored with the ledger.

A restart before a panel switches used to start the count over (2026-11-24,
a second DAU: 12.5 h until the switch). The drops and the evidence hours
are now stored with the ledger, and expire after DELTA_EVIDENCE_KEEP_SECS so
counter resets months apart never add up to a switch.
"""

import random

import pytest

from custom_components.ldata.const import ENERGY_TRACKING_MODE
from custom_components.ldata.ldata_energy import (
    DELTA_EVIDENCE_HOURS,
    DELTA_EVIDENCE_KEEP_SECS,
    LDATAEnergyLedger,
)
from tests.test_ldata_energy_mode import (  # noqa: F401  (fixtures)
    PANEL,
    _dau_hour,
    _dau_service,
    _pacific_time,
    _run_counter_panel,
    _ts,
    clock,
)

EMPTY = {"dropped": {}, "first_drops": {}, "hours": {}}


def _evidence_until(service, clock, rng, hours: int, start_hour: int = 10) -> int:  # noqa: F811
    """Run DAU hours until the panel has ``hours`` evidence hours; return the next hour."""
    hour = start_hour
    while service.energy_ledger.delta_detector.evidence_hours(PANEL) < hours:
        _dau_hour(service, clock, rng, 14, hour)
        assert service.panel_uses_hourly_energy(PANEL) is False
        hour += 1
    return hour


def test_detection_evidence_survives_a_restart(clock) -> None:  # noqa: F811
    rng = random.Random(116)
    service = _dau_service(clock)
    hour = _evidence_until(service, clock, rng, DELTA_EVIDENCE_HOURS - 1)
    # New evidence marks the ledger for saving.
    stored = service.energy_ledger.take_unsaved()
    assert stored is not None
    assert len(stored["delta_detector"]["hours"][PANEL]) == DELTA_EVIDENCE_HOURS - 1

    restarted = _dau_service(clock, stored=stored)
    assert restarted.energy_ledger.delta_detector.evidence_hours(PANEL) == DELTA_EVIDENCE_HOURS - 1
    # One more evidence hour switches the panel. The first burst after the
    # restart has nothing to compare with.
    for later in range(hour, hour + 6):
        _dau_hour(restarted, clock, rng, 14, later)
        if restarted.panel_uses_hourly_energy(PANEL):
            break
    assert restarted.panel_uses_hourly_energy(PANEL) is True
    assert later - hour <= 2
    # The decided panel's evidence is dropped, also from what is stored.
    assert restarted.energy_ledger.delta_detector.evidence_hours(PANEL) == 0
    assert restarted.energy_ledger.as_dict()["delta_detector"] == EMPTY


def test_without_stored_evidence_a_restart_starts_over(clock) -> None:  # noqa: F811
    """The same run as above, restarted from a ledger without the evidence (before this change)."""
    rng = random.Random(116)
    service = _dau_service(clock)
    hour = _evidence_until(service, clock, rng, DELTA_EVIDENCE_HOURS - 1)
    stored = service.energy_ledger.take_unsaved()
    del stored["delta_detector"]

    restarted = _dau_service(clock, stored=stored)
    assert restarted.energy_ledger.delta_detector.evidence_hours(PANEL) == 0
    _dau_hour(restarted, clock, rng, 14, hour)
    assert restarted.panel_uses_hourly_energy(PANEL) is False


def test_values_without_drops_change_no_evidence(clock) -> None:  # noqa: F811
    """A counter panel's values never make the detector ask for a save."""
    service, *_ = _run_counter_panel(clock, 0.3, hours=2)
    assert service.energy_ledger.delta_detector.take_changed() is False
    assert service.energy_ledger.as_dict()["delta_detector"] == EMPTY


def test_only_new_evidence_marks_the_ledger_for_saving() -> None:
    ledger = LDATAEnergyLedger()
    ledger.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", _ts(14, 0, 0, 36))
    assert ledger.dirty is False
    ledger.observe_deltas(PANEL, "b", {"1": 0.1}, "WS", _ts(14, 1, 0, 36))  # first drop
    assert ledger.take_unsaved() is not None
    ledger.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", _ts(14, 2, 0, 36))
    assert ledger.dirty is False
    ledger.observe_deltas(PANEL, "b", {"1": 0.1}, "WS", _ts(14, 3, 0, 36))  # evidence
    assert ledger.take_unsaved() is not None
    ledger.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", _ts(14, 3, 10))
    ledger.observe_deltas(PANEL, "b", {"1": 0.1}, "WS", _ts(14, 3, 20))  # same hour again
    assert ledger.dirty is False


def test_a_later_drop_in_an_evidence_hour_is_saved(clock) -> None:  # noqa: F811
    """A breaker's later drop restarts its DELTA_EVIDENCE_KEEP_SECS, also in an hour that is evidence already."""
    ledger = LDATAEnergyLedger()
    for key in ("b", "c"):
        ledger.observe_deltas(PANEL, key, {"1": 0.4}, "WS", _ts(14, 0, 0, 36))
        ledger.observe_deltas(PANEL, key, {"1": 0.1}, "WS", _ts(14, 1, 0, 36))  # first drops
    ledger.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", _ts(14, 2, 0, 36))
    ledger.observe_deltas(PANEL, "b", {"1": 0.1}, "WS", _ts(14, 3, 0, 36))  # evidence hour 3
    ledger.observe_deltas(PANEL, "c", {"1": 0.4}, "WS", _ts(14, 2, 0, 36))
    ledger.take_unsaved()
    ledger.observe_deltas(PANEL, "c", {"1": 0.1}, "WS", _ts(14, 3, 0, 37))
    saved = ledger.take_unsaved()
    assert saved is not None
    restored = LDATAEnergyLedger()
    restored.load(saved)
    assert restored.delta_detector.as_dict() == ledger.delta_detector.as_dict()


def test_detection_evidence_expires(clock) -> None:  # noqa: F811
    ledger = LDATAEnergyLedger()
    for hour in (1, 3):
        ledger.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", _ts(14, hour - 1, 0, 36))
        ledger.observe_deltas(PANEL, "b", {"1": 0.1}, "WS", _ts(14, hour, 0, 36))
    assert ledger.delta_detector.evidence_hours(PANEL) == 1
    stored = ledger.take_unsaved()
    # The leg's latest drop (hour 3), from which it counts on.
    assert stored["delta_detector"]["dropped"] == {PANEL: {"b": {"1": int(_ts(14, 3))}}}

    restarted = LDATAEnergyLedger()
    restarted.load(stored)
    assert restarted.delta_detector.evidence_hours(PANEL) == 1
    # Past DELTA_EVIDENCE_KEEP_SECS the old drop and evidence no longer
    # count: a drop is a first drop again, and saved.
    later = _ts(14, 3) + DELTA_EVIDENCE_KEEP_SECS + 3600
    restarted.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", later + 36)
    restarted.observe_deltas(PANEL, "b", {"1": 0.1}, "WS", later + 3600 + 36)
    assert restarted.delta_detector.evidence_hours(PANEL) == 0
    assert restarted.dirty is True
    restarted.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", later + 2 * 3600 + 36)
    restarted.observe_deltas(PANEL, "b", {"1": 0.1}, "WS", later + 3 * 3600 + 36)
    assert restarted.delta_detector.evidence_hours(PANEL) == 1


def test_stored_evidence_of_a_decided_panel_is_dropped(clock) -> None:  # noqa: F811
    stored = {
        "panel_modes": {PANEL: "counter"},
        "breakers": {},
        "delta_detector": {
            "dropped": {PANEL: {"b": {"1": int(_ts(14, 1))}}, "LDATA-2": {"c": {"2": int(_ts(14, 2))}}},
            "first_drops": {PANEL: {str(int(_ts(14, 1))): ["b"]}},
            "hours": {PANEL: [int(_ts(14, 3)), int(_ts(14, 5))], "LDATA-2": [int(_ts(14, 4))]},
        },
    }
    ledger = LDATAEnergyLedger()
    ledger.load(stored)
    assert ledger.as_dict()["delta_detector"] == {
        "dropped": {"LDATA-2": {"c": {"2": int(_ts(14, 2))}}},
        "first_drops": {},
        "hours": {"LDATA-2": [int(_ts(14, 4))]},
    }
    # Saved without it.
    assert ledger.dirty is True


def test_hourly_deltas_keep_the_evidence_for_a_return_to_auto(clock) -> None:  # noqa: F811
    rng = random.Random(116)
    service = _dau_service(clock)
    hour = _evidence_until(service, clock, rng, DELTA_EVIDENCE_HOURS - 1)
    stored = service.energy_ledger.take_unsaved()

    forced = _dau_service(clock, options={ENERGY_TRACKING_MODE: "hourly"}, stored=stored)
    _dau_hour(forced, clock, rng, 14, hour)
    assert forced.energy_ledger.delta_detector.evidence_hours(PANEL) == DELTA_EVIDENCE_HOURS - 1
    assert forced.energy_ledger.panel_mode(PANEL) is None

    auto = _dau_service(clock, stored=forced.energy_ledger.as_dict())
    assert auto.energy_ledger.delta_detector.evidence_hours(PANEL) == DELTA_EVIDENCE_HOURS - 1
    hour += 1
    start = hour
    while not auto.panel_uses_hourly_energy(PANEL):
        _dau_hour(auto, clock, rng, 14, hour)
        hour += 1
    # One more evidence hour, not DELTA_EVIDENCE_HOURS.
    assert auto.energy_ledger.panel_mode(PANEL) == "hourly"
    assert auto.energy_ledger.delta_detector.evidence_hours(PANEL) == 0
    assert hour - start <= 2


def test_lifetime_counter_drops_the_evidence_from_auto(clock) -> None:  # noqa: F811
    rng = random.Random(116)
    service = _dau_service(clock)
    hour = _evidence_until(service, clock, rng, DELTA_EVIDENCE_HOURS - 1)
    stored = service.energy_ledger.take_unsaved()

    forced = _dau_service(clock, options={ENERGY_TRACKING_MODE: "counter"}, stored=stored)
    # The listing read at setup already drops it.
    assert forced.energy_ledger.delta_detector.evidence_hours(PANEL) == 0
    _dau_hour(forced, clock, rng, 14, hour)
    assert forced.energy_ledger.delta_detector.evidence_hours(PANEL) == 0
    assert forced.energy_ledger.as_dict()["delta_detector"] == EMPTY
    assert forced.energy_ledger.dirty is True


def test_evidence_from_a_clock_that_ran_ahead_is_dropped() -> None:
    ledger = LDATAEnergyLedger()
    ahead = 400 * 24 * 3600  # the clock ran over a year ahead
    for hour in (1, 2, 3):
        ledger.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", _ts(14, hour, 0, 36) + ahead)
        ledger.observe_deltas(PANEL, "b", {"1": 0.1}, "WS", _ts(14, hour, 30, 36) + ahead)
    assert ledger.delta_detector.evidence_hours(PANEL) > 0
    # The clock is corrected.
    ledger.observe_deltas(PANEL, "c", {"1": 0.4}, "WS", _ts(14, 9, 0, 36))
    assert ledger.delta_detector.as_dict() == EMPTY


def test_a_clock_behind_at_startup_keeps_the_evidence(clock) -> None:  # noqa: F811
    """A host without a real-time clock starts days behind until NTP sets it."""
    ledger = LDATAEnergyLedger()
    for hour in (1, 3):
        ledger.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", _ts(14, hour - 1, 0, 36))
        ledger.observe_deltas(PANEL, "b", {"1": 0.1}, "WS", _ts(14, hour, 0, 36))
    stored = ledger.take_unsaved()
    clock.value = _ts(14, 3) - 3 * 24 * 3600
    restarted = LDATAEnergyLedger()
    restarted.load(stored)
    restarted.observe_deltas(PANEL, "c", {"1": 0.4}, "WS", clock.value)
    assert restarted.delta_detector.evidence_hours(PANEL) == 1
    assert restarted.delta_detector.as_dict()["dropped"][PANEL]["b"] == {"1": int(_ts(14, 3))}


def test_a_first_drop_expires_with_the_evidence() -> None:
    ledger = LDATAEnergyLedger()
    ledger.observe_deltas(PANEL, "a", {"1": 0.4}, "WS", _ts(14, 0, 0, 36))
    ledger.observe_deltas(PANEL, "a", {"1": 0.1}, "WS", _ts(14, 1, 0, 36))
    assert ledger.as_dict()["delta_detector"]["first_drops"] == {PANEL: {str(int(_ts(14, 1))): ["a"]}}
    later = _ts(14, 1) + DELTA_EVIDENCE_KEEP_SECS + 3600
    ledger.observe_deltas(PANEL, "b", {"1": 0.4}, "WS", later)
    assert ledger.as_dict()["delta_detector"] == EMPTY


@pytest.mark.parametrize(
    "detector",
    [
        None,
        "x",
        {
            "dropped": {"P": {"b": {"3": 0, "1": "x"}}, "Q": "x"},
            "first_drops": {"P": {"x": ["b"], "7": "b"}},
            "hours": {"P": "x"},
        },
    ],
)
def test_garbage_detection_evidence_is_dropped(detector) -> None:
    ledger = LDATAEnergyLedger()
    ledger.load({"panel_modes": {}, "breakers": {}, "delta_detector": detector})
    assert ledger.as_dict()["delta_detector"] == EMPTY
