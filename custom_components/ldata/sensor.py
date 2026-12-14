"""Support for power sensors in LDATA devices."""

from __future__ import annotations

import datetime
from dataclasses import dataclass
import logging
import time
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    ATTR_UNIT_OF_MEASUREMENT,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
    UnitOfElectricCurrent,
    UnitOfElectricPotential,
    UnitOfEnergy,
    UnitOfFrequency,
    UnitOfPower,
)
from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.entity import EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.restore_state import ExtraStoredData, RestoreEntity, RestoredExtraData
from homeassistant.helpers.typing import StateType
from homeassistant.exceptions import HomeAssistantError
from homeassistant.util import dt as dt_util
from homeassistant.util.unit_conversion import EnergyConverter

from .const import (
    DOMAIN,
    LOGGER_NAME,
    DECORA_MODELS_GFCI,
    ENABLE_DECORA,
    ENABLE_DECORA_DEFAULT,
    GAP_HANDLING,
    GAP_HANDLING_DEFAULT,
    GAP_HANDLING_SKIP,
    GAP_HANDLING_EXTRAPOLATE,
    GAP_HANDLING_AVERAGE,
    GAP_THRESHOLD,
    GAP_THRESHOLD_DEFAULT,
    HW_COUNTER_NONE_TOLERANCE,
    HW_COUNTER_TRANSIENT_KWH,
    MAX_DAILY_ENERGY_KWH,
)
from .coordinator import LDATAUpdateCoordinator
from .decora_entity import DecoraEntity, add_entities_grouped_by_decora_room
from .ldata_base_entity import (
    PanelOnlineMixin,
    add_entities_grouped_by_panel,
    find_panel,
    is_panel_offline,
    is_source_offline,
)
from .ldata_ct_entity import LDATACTEntity
from .ldata_energy import current_daily_date
from .ldata_entity import LDATAEntity
from .solar import is_solar

_LOGGER = logging.getLogger(LOGGER_NAME)

# Daily energy sensors round to 2 decimal places; a true hardware/rounding
# jitter dip is on the order of a hundredth of a kWh (e.g. 21.31 -> 21.30).
# Used by the TOTAL_INCREASING native_value clamp below to distinguish real
# jitter from a legitimate mid-day correction (monotonic-guard/re-baseline/
# spike-rejection flow) — a ratio-based check can't tell those apart since
# corrections aren't always near-zero. The clamp only applies within one day:
# the day's reset always passes, however small yesterday's total was.
_DAILY_JITTER_EPSILON_KWH = 0.05

# A difference between a ledger-backed sensor's state and its ledger total
# below this is float rounding of the increments added, not an offset.
_LEDGER_OFFSET_EPSILON_KWH = 1e-9

# Seconds after a ledger-backed daily sensor's day reset to 0 before it
# writes the new day's ledger total (see LDATADailyUsageSensor._update_hourly).
_DAILY_RESET_FOLLOW_UP_S = 1.0


def _check_spike_and_update(
    state: float | None,
    pending_state: float | None,
    new_value: float,
    entity_id: str,
    log_enabled: bool,
    *,
    low_threshold: float = 1.0,
    high_absolute: float = 100.0,
    high_ratio: float = 1.5,
) -> tuple[float | None, float | None, bool]:
    """Shared spike detection with pending-state confirmation.

    Returns (new_state, new_pending_state, accepted).
    If accepted is True, new_state holds the value to write.
    If False, the caller should skip the write.
    """
    is_potential_spike = False
    if state is None:
        # First update — no spike detection possible
        return new_value, None, True

    current = float(state)
    if current <= low_threshold and new_value > high_absolute:
        is_potential_spike = True
    elif current > low_threshold and new_value > (current * high_ratio):
        is_potential_spike = True

    if not is_potential_spike:
        return new_value, None, True

    # Spike detected — check pending confirmation
    if pending_state is not None:
        if pending_state != 0 and abs(new_value - pending_state) / abs(pending_state) < 0.15:
            if log_enabled:
                _LOGGER.info("Accepting consistent high value for %s: %s", entity_id, new_value)
            return new_value, None, True
        else:
            if log_enabled:
                _LOGGER.warning("Discarding inconsistent spike for %s: new=%s, pending=%s", entity_id, new_value, pending_state)
            return state, new_value, False
    else:
        if log_enabled:
            _LOGGER.warning("High value detected for %s. Pending verification: %s", entity_id, new_value)
        return state, new_value, False


def _log_data_warnings_enabled(coordinator) -> bool:
    """Check if data value warning logging is enabled."""
    return coordinator.config_entry.options.get("log_data_warnings", True)


def _log_warnings_enabled(coordinator) -> bool:
    """Check if general warning logging is enabled."""
    return coordinator.config_entry.options.get("log_warnings", True)


def _hourly_energy_ledger(coordinator, panel_id):
    """Return the energy ledger if this panel's consumption comes from hourly deltas (LDATA)."""
    service = getattr(coordinator, "_service", None)
    if service is not None and panel_id and service.panel_uses_hourly_energy(panel_id) is True:
        return service.energy_ledger
    return None


def _import_power(coordinator, breaker: dict, raw_power: float) -> float:
    """Return the watts a breaker feeds into the panel bus, for import energy.

    Import is energy flowing back into the panel through a breaker (solar
    generation). A solar breaker reports generation as positive watts. On
    LDATA panels a load breaker's watts are always its consumption: it has
    no import, and its Import sensors stay where they are. The panel Daily
    Import total already counts only solar breakers, so the breaker sensors
    now agree with it. Other panels keep max(power, 0): their import sensors
    exist only for breakers detected as exporters.
    """
    if (
        breaker.get("branch_type") != "Solar"
        and _hourly_energy_ledger(coordinator, breaker.get("panel_id")) is not None
    ):
        return 0.0
    return max(raw_power, 0.0)


def _ledger_extra_data(state: float | None, ledger_ref: float | None) -> ExtraStoredData | None:
    """Return the unrounded state of a ledger-backed energy sensor, for restore."""
    if state is None or ledger_ref is None:
        return None
    return RestoredExtraData({"ledger_state": state, "ledger_ref": ledger_ref})


async def _restored_ledger_state(entity: RestoreEntity, ledger_ref: float) -> float | None:
    """Return the unrounded state a ledger-backed energy sensor saved with ``ledger_ref``, or None.

    The recorded state is rounded to 0.01 kWh, while the sensor adds exact
    ledger increments to its state: restoring the rounded value shifted the
    state against the ledger by up to 0.005 kWh at every restart, and the
    shift went into the long-term statistics.
    """
    extra = await entity.async_get_last_extra_data()
    data = extra.as_dict() if extra is not None else {}
    state, ref = data.get("ledger_state"), data.get("ledger_ref")
    if (
        isinstance(state, (int, float)) and not isinstance(state, bool)
        and isinstance(ref, (int, float)) and not isinstance(ref, bool)
        and ref == ledger_ref
    ):
        return float(state)
    return None


def _recorded_kwh(state) -> float:
    """Return a recorded energy state in kWh.

    The recorder keeps the state in the display unit, which the user can
    change (to Wh, say). Raises ValueError if it is not a number in a known
    energy unit.
    """
    value = float(state.state)
    unit = (state.attributes or {}).get(ATTR_UNIT_OF_MEASUREMENT)
    if unit in (None, UnitOfEnergy.KILO_WATT_HOUR):
        return value
    try:
        return EnergyConverter.convert(value, unit, UnitOfEnergy.KILO_WATT_HOUR)
    except HomeAssistantError as err:
        raise ValueError(f"unknown energy unit {unit!r}") from err


def _ledger_key(breaker: dict) -> str:
    """Return the energy-ledger key of a breaker."""
    return breaker.get("stable_id") or breaker["id"]


# ── Spike-detection threshold ─────────────────────────────────────────────────
# Used by LDATACTOutputSensor to catch genuine firmware glitches.
# Any reading above this is implausible on a residential service:
# 200 A × 240 V = 48 kW theoretical maximum; 25 kW leaves ample headroom
# for simultaneous EV charging, HVAC, and cooking while still flagging
# absurd values.  The previous zero-to-high (> 3 kW) and ratio-based (10×)
# checks produced false positives on the grid CT, which legitimately swings
# from near-zero (solar covering load) to 6+ kW the moment a large appliance
# starts — instantaneous power can jump by any amount in one tick.
_CT_POWER_MAX_W = 25_000

# Hard ceiling — no residential/light-commercial CT clamp reading should ever
# get close to this. Unlike _CT_POWER_MAX_W (which only holds a reading
# pending until a second, similarly-sized reading "confirms" it), values past
# this are discarded outright with no confirmation path at all. This closes
# a real gap: if the cloud ever emits the same badly-corrupted value twice in
# a row (observed in practice — a repeatable-looking glitch, not one-off
# noise), the ordinary pending/confirm dance would otherwise accept it.
_CT_POWER_HARD_MAX_W = 50_000


def _calc_pxt_energy(
    time_span: float,
    last_power: float | None,
    current_power: float,
    current_state: float,
    options: dict,
    entity_id: str,
    log_enabled: bool,
) -> float:
    """Apply gap-handling policy and return new cumulative energy (kWh).

    Args:
        time_span:     Seconds since last update.
        last_power:    Last recorded power reading in Watts (None = unknown).
        current_power: Current power reading in Watts.
        current_state: Current accumulated energy in kWh.
        options:       Config-entry options dict (for gap threshold/mode).
        entity_id:     Entity ID string (for log messages).
        log_enabled:   Whether data-warning debug logs are enabled.
    """
    gap_threshold_secs = options.get(GAP_THRESHOLD, GAP_THRESHOLD_DEFAULT) * 60
    gap_mode = options.get(GAP_HANDLING, GAP_HANDLING_DEFAULT)

    if time_span > gap_threshold_secs:
        if gap_mode == GAP_HANDLING_SKIP:
            if log_enabled:
                _LOGGER.debug(
                    "Gap detected for %s: %.1fs (threshold %.1fs) — skipping",
                    entity_id, time_span, gap_threshold_secs,
                )
            return current_state  # no change
        elif gap_mode == GAP_HANDLING_EXTRAPOLATE:
            energy_kwh = ((last_power or 0) * time_span) / 3_600_000.0
        elif gap_mode == GAP_HANDLING_AVERAGE:
            avg_power = ((last_power or 0) + current_power) / 2.0
            energy_kwh = (avg_power * time_span) / 3_600_000.0
        else:
            energy_kwh = 0.0
    else:
        avg_power = ((last_power or 0) + current_power) / 2.0
        energy_kwh = (avg_power * time_span) / 3_600_000.0

    # Sanity-cap a single update's energy delta. Daily sensors already clamp
    # their cumulative total via MAX_DAILY_ENERGY_KWH downstream, but lifetime
    # (TOTAL_INCREASING) accumulators have no other cap — an unbounded gap
    # (e.g. from a host clock jumping forward after an NTP resync) would
    # otherwise inject an implausible one-shot spike that permanently
    # inflates the Energy dashboard total with no recovery path.
    energy_kwh = max(0.0, min(energy_kwh, MAX_DAILY_ENERGY_KWH))

    return current_state + energy_kwh


# The longest time since the last accepted counter reading that is made up with
# power×time when a panel is demoted (see _catch_up_pxt). A breaker's counters
# come every 60 s and a CT's every 300 s, and the trust check needs
# HW_COUNTER_DEMOTE_EVIDENCE odd readings in a row, so a demotion lands up to
# 15 minutes after the last accepted one. More than this is an outage or a
# stopped hub: what the circuit drew is unknown.
PXT_CATCH_UP_MAX_SECS = 1200.0


def _note_counter_reading(entity, power: float) -> None:
    """Remember when a counter reading was last accepted, and the power then.

    If the panel is demoted to power×time, the first step starts from here
    instead of from nothing (see _catch_up_pxt).
    """
    entity._counter_reading = (time.monotonic(), power)


def _catch_up_pxt(entity, current_power: float, bound_kwh) -> float:
    """Return the energy since the last accepted counter reading, once.

    A demoted panel's sensors keep the total of their last accepted counter
    reading, and the readings that led to the demotion were not accepted. The
    circuit kept drawing power meanwhile and the WebSocket kept reporting it.
    This is one step, at the switch: the mean of the power then and now over
    the time since, at most PXT_CATCH_UP_MAX_SECS and at most
    ``bound_kwh(seconds)`` (what the circuit could have carried). It is
    not a running total beside the counters, so there is nothing to keep in
    step with them. The stamp is used up by this call.
    """
    reading = entity._counter_reading
    entity._counter_reading = None
    if reading is None:
        return 0.0
    then, power_then = reading
    span = time.monotonic() - then
    if span <= 0 or span > PXT_CATCH_UP_MAX_SECS:
        return 0.0
    kwh = (power_then + current_power) / 2.0 * span / 3_600_000.0
    return max(0.0, min(kwh, bound_kwh(span)))


def _log_catch_up(entity, added: float) -> None:
    """Log the energy made up at a switch to power×time (see _catch_up_pxt)."""
    _LOGGER.info(
        "%s: panel switched to power×time, adding %.3f kWh for the time "
        "since its last accepted counter reading", entity.entity_id, added,
    )


def _pause_integration(entity) -> None:
    """Stop integrating power until the source reports again.

    A panel or breaker that is offline sends no readings: the coordinator only
    re-publishes the last ones. Integrating those would add the last power
    times the whole outage (a 3 kW circuit adds 18 kWh in six hours) to a total
    that Home Assistant's Energy dashboard cannot take back. What the circuit
    drew meanwhile is unknown, so it is not counted. Dropping the clock makes
    the next live reading start a fresh interval, with the total kept.
    """
    entity._last_update_time = None
    entity._last_power = None
    entity._counter_reading = None


@dataclass(frozen=True, kw_only=True)
class SensorDescription(SensorEntityDescription):
    """SensorEntityDescription for LDATA entities."""

    unique_id_suffix: str | None = None
    name: str | None = None


# Indices into SENSOR_TYPES below — named so call sites read as
# SENSOR_TYPES[POWER] instead of an unexplained SENSOR_TYPES[POWER].
POWER, VOLTAGE, CURRENT, FREQUENCY, IMPORT, CONSUMPTION = range(6)

SENSOR_TYPES = (
    SensorDescription(  # POWER
        device_class=SensorDeviceClass.POWER,
        state_class=SensorStateClass.MEASUREMENT,
        native_unit_of_measurement=UnitOfPower.WATT,
        name="Watts",
        key="power",
        unique_id_suffix="_watts",
    ),
    SensorDescription(  # VOLTAGE
        device_class=SensorDeviceClass.VOLTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        native_unit_of_measurement=UnitOfElectricPotential.VOLT,
        name="Volts",
        key="voltage",
        unique_id_suffix="_volts",
    ),
    SensorDescription(  # CURRENT
        device_class=SensorDeviceClass.CURRENT,
        state_class=SensorStateClass.MEASUREMENT,
        native_unit_of_measurement=UnitOfElectricCurrent.AMPERE,
        name="Amps",
        key="current",
        unique_id_suffix="_amps",
    ),
    SensorDescription(  # FREQUENCY
        device_class=SensorDeviceClass.FREQUENCY,
        state_class=SensorStateClass.MEASUREMENT,
        native_unit_of_measurement=UnitOfFrequency.HERTZ,
        name="Frequency",
        key="frequency",
        unique_id_suffix="_hz",
    ),
    SensorDescription(  # IMPORT
        device_class=SensorDeviceClass.ENERGY,
        state_class=SensorStateClass.TOTAL_INCREASING,
        native_unit_of_measurement=UnitOfEnergy.KILO_WATT_HOUR,
        name="Import",
        key="import",
        unique_id_suffix="_Import_kWh",
    ),
    SensorDescription(  # CONSUMPTION
        device_class=SensorDeviceClass.ENERGY,
        state_class=SensorStateClass.TOTAL_INCREASING,
        native_unit_of_measurement=UnitOfEnergy.KILO_WATT_HOUR,
        name="Consumption",
        key="consumption",
        unique_id_suffix="_Consumption_kWh",
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    config_entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Add the power and kilowatt sensors for the breakers."""

    # Get the coordinator from hass.data
    coordinator: LDATAUpdateCoordinator = hass.data[DOMAIN][config_entry.entry_id]

    # If the coordinator has no data (e.g., auth failed in __init__.py),
    # stop setup here to prevent a crash.
    if not coordinator.data:
        _LOGGER.warning(
            "Coordinator has no data, skipping sensor setup. "
            "This may be due to an authentication error or network issue."
        )
        return

    # Create a single list to add all entities at the end
    entities_to_add: list[SensorEntity] = []

    for ct_id, ct_data in coordinator.data.get("cts", {}).items():
        entities_to_add.append(
            LDATAEnergyUsageSensor(coordinator, ct_data, SENSOR_TYPES[IMPORT])
        )
        entities_to_add.append(
            LDATAEnergyUsageSensor(coordinator, ct_data, SENSOR_TYPES[CONSUMPTION])
        )
        entities_to_add.append(
            LDATACTOutputSensor(coordinator, ct_data, SENSOR_TYPES[CURRENT])
        )
        entities_to_add.append(
            LDATACTOutputSensor(coordinator, ct_data, SENSOR_TYPES[POWER])
        )
        entities_to_add.append(
            LDATACTDailyUsageSensor(coordinator, ct_data)
        )
        entities_to_add.append(
            LDATACTDailyUsageSensor(coordinator, ct_data, energy_key="import")
        )

    ent_reg = er.async_get(hass)

    def _breaker_has_hw_counters(b_data) -> bool:
        """Return True if the breaker's panel uses hw energy counters (v1 firmware).

        On v2+ firmware, energyImport is a PERIOD counter that is non-zero for
        every breaker — including pure loads.  The _imp > 0 gate is only
        meaningful on v1 panels where energyImport is a monotonic lifetime
        counter that proves the breaker has exported energy to the grid.
        """
        panel_id = b_data.get("panel_id")
        if panel_id and hasattr(coordinator, '_service') and coordinator._service:
            if coordinator._service.panel_uses_hourly_energy(panel_id) is True:
                # LDATA: consumption comes from the hourly-delta ledger, but the
                # import-sensor gates keep their v1 behaviour (registry fallback,
                # no period-counter heuristics). energyImport is null on LDATA,
                # so the v2 ratio heuristics would only misfire on it.
                return True
            return coordinator._service.panel_has_hw_counters(panel_id)
        return True  # unknown firmware — assume v1 to be conservative

    def _remove_registry_entry(uid: str) -> None:
        """Remove an entity from the registry by unique_id if it exists."""
        eid = ent_reg.async_get_entity_id("sensor", DOMAIN, uid)
        if eid:
            ent_reg.async_remove(eid)
            _LOGGER.info("Removed stale sensor from registry: %s", eid)

    for breaker_id, breaker_data in coordinator.data.get("breakers", {}).items():
        # NOTE: the daily consumption sensor is added AFTER solar classification
        # so we can pass is_solar_breaker correctly (see below).

        # Cache once — called in 3 places below (v1/v2 firmware detection).
        _has_hw_counters = _breaker_has_hw_counters(breaker_data)

        _imp  = float(breaker_data.get("import", 0) or 0)
        _cons = float(breaker_data.get("consumption", 0) or 0)
        # The import sensors' unique ids are built from the breaker's stable
        # id (LDATABaseEntity._build_device_id). These were built from the
        # raw id, which differs from it since Leviton's firmware 2.2.0 id
        # change, so on those panels the registry lookups and removals below
        # never matched. The options lists may still hold the raw-id form,
        # which is read alongside.
        _stable_id = breaker_data.get("stable_id") or breaker_id
        _daily_import_uid    = f"{coordinator.unique_id_prefix}-ldata_{_stable_id}_todaymw_import"
        _lifetime_import_uid = f"{coordinator.unique_id_prefix}-ldata_{_stable_id}__Import_kWh"
        _import_uids = {
            _daily_import_uid,
            _lifetime_import_uid,
            f"{coordinator.unique_id_prefix}-ldata_{breaker_id}_todaymw_import",
            f"{coordinator.unique_id_prefix}-ldata_{breaker_id}__Import_kWh",
        }
        _has_daily_import    = ent_reg.async_get_entity_id("sensor", DOMAIN, _daily_import_uid)    is not None
        _has_lifetime_import = ent_reg.async_get_entity_id("sensor", DOMAIN, _lifetime_import_uid) is not None

        # ── Import-sensor creation gates ──────────────────────────────────────
        #
        # v1 panels: energyImport is a monotonic lifetime counter.
        #   Non-zero at startup proves this breaker has exported energy (solar/
        #   generator).  Use it as the primary creation gate.
        #
        # v2 panels: energyImport is a PERIOD counter.
        #   It resets every bandwidth toggle (~5 min) and is non-zero for ANY
        #   breaker — including pure loads like an oven.  The _imp > 0 check is
        #   meaningless here; instead use the ratio of import to consumption:
        #
        #     • Solar breaker  → period import >> period consumption
        #       (the breaker exports; its consumption ≈ 0 or very small)
        #     • Load breaker   → period import ≈ period consumption
        #       (the firmware mirrors consumption into import as an artifact)
        #
        # Registry fallback (both v1 and v2): if a sensor already exists in
        #   the entity registry from a prior legitimate run, keep recreating it
        #   even when the current period counter returns null or 0.
        #
        # Spurious v2 registry cleanup: when import ≈ consumption AND both are
        #   non-trivially non-zero, the registry entry is a load-breaker
        #   artifact.  Actively remove it so HA orphans the entity and the user
        #   can delete it — or it simply disappears on the next restart.
        # ─────────────────────────────────────────────────────────────────────

        # v1: non-zero lifetime counter = confirmed solar/generator
        _imp_valid = _imp > 0 and _has_hw_counters

        # v2: detect solar/generator breakers.
        #
        # PRIMARY — branchType field (API 1.57.1+):
        #   Set by the user in the Leviton app; 'Solar' is authoritative.
        #   Works at any time of day regardless of current period-counter values.
        _branch_type = breaker_data.get("branch_type", "")
        _branch_is_solar = _branch_type == "Solar"
        #
        # FALLBACK — period-counter ratio heuristic (older firmware / missing field):
        #   Solar:  energyImport >> energyConsumption (exporting to bus).
        #   Load:   energyImport ≈ energyConsumption (firmware mirrors cons→imp).
        #   Require _imp > 0.05 to filter noise when the device is off (_cons = 0
        #   makes the ratio check trivially True for any tiny artifact value).
        _v2_ratio_signal = (
            not _has_hw_counters
            and not _branch_type           # only use when branchType is absent
            and _imp > 0.05               # non-trivial export (not just noise)
            and _imp > _cons * 3          # import far exceeds consumption
        )
        _v2_solar_signal = _branch_is_solar or _v2_ratio_signal

        # ── Persisted load suppression ─────────────────────────────────────────
        # suppressed_import_uids: breakers confirmed as load artifacts.
        # Suppression is permanent — survives restarts even when appliance is off
        # (and thus _cons ≈ 0, making runtime ratio detection unreliable).
        _suppressed_uids: set = set(
            config_entry.options.get("suppressed_import_uids", [])
        )
        _already_suppressed = bool(_import_uids & _suppressed_uids)

        # ── Persisted solar confirmation ───────────────────────────────────────
        # confirmed_solar_import_uids: breakers positively identified as solar/
        # generator exporters.  On v2 panels this replaces the raw registry
        # fallback (_has_daily_import / _has_lifetime_import) so that a
        # historical registry entry for a load breaker (oven, dryer, …) does
        # NOT cause its import entity to be recreated.
        _confirmed_solar_uids: set = set(
            config_entry.options.get("confirmed_solar_import_uids", [])
        )
        _is_confirmed_solar = bool(_import_uids & _confirmed_solar_uids)

        # Persist solar classification the first time we detect it.
        if _v2_solar_signal and not _is_confirmed_solar:
            _confirmed_solar_uids.add(_daily_import_uid)
            _confirmed_solar_uids.add(_lifetime_import_uid)
            hass.config_entries.async_update_entry(
                config_entry,
                options={**config_entry.options,
                         "confirmed_solar_import_uids": list(_confirmed_solar_uids)},
            )
            _is_confirmed_solar = True
            _LOGGER.info(
                "Breaker '%s': confirmed solar/generator exporter — "
                "import sensors will persist across restarts",
                breaker_data.get("name", breaker_id),
            )

        # v2: import ≈ consumption = load-breaker firmware artifact.
        # Never fires for breakers explicitly classified as solar by branchType —
        # a solar breaker with small counter values (e.g. early morning) must not
        # be misidentified as a load and have its import entities suppressed.
        _v2_load_artifact = (not _branch_is_solar) and (
            _already_suppressed or (
                not _has_hw_counters
                and _imp > 0
                and _cons > 0.01          # both counters are non-trivially non-zero
                and _imp <= _cons * 3     # import is not significantly above consumption
            )
        )

        if _v2_load_artifact:
            # Remove any spurious registry entries so these entities become
            # orphaned (enabling deletion) and are not recreated.
            for _uid in _import_uids:
                _remove_registry_entry(_uid)
            _has_daily_import    = False
            _has_lifetime_import = False
            _is_confirmed_solar  = False
            # Persist the suppression so it survives restarts even when the
            # appliance is off (and thus _cons ≈ 0 next time).
            options_patch: dict = {}
            if not _already_suppressed:
                _suppressed_uids.add(_daily_import_uid)
                _suppressed_uids.add(_lifetime_import_uid)
                options_patch["suppressed_import_uids"] = list(_suppressed_uids)
            # Also evict from confirmed_solar if somehow present (defensive).
            if _import_uids & _confirmed_solar_uids:
                _confirmed_solar_uids -= _import_uids
                options_patch["confirmed_solar_import_uids"] = list(_confirmed_solar_uids)
            if options_patch:
                hass.config_entries.async_update_entry(
                    config_entry,
                    options={**config_entry.options, **options_patch},
                )
            _LOGGER.info(
                "Breaker '%s': v2 load artifact detected "
                "(import=%.3f kWh ≈ consumption=%.3f kWh) — "
                "suppressing import sensors permanently",
                breaker_data.get("name", breaker_id), _imp, _cons,
            )

        # For v2 panels, the registry fallback is replaced by the explicit
        # confirmed-solar list.  A historical registry entry alone (from a
        # load breaker that was spuriously created in a prior run) is no
        # longer sufficient to recreate import entities.
        # For v1 panels, the registry fallback is kept as-is (safe, since
        # v1 only created import entities for genuine exporters).
        _import_fallback = (
            (_has_daily_import or _has_lifetime_import)
            if _has_hw_counters
            else _is_confirmed_solar
        )

        # ── Breaker Daily Consumption sensor ──────────────────────────────────
        # For solar breakers: tracks inverter standby draw (max(-power, 0)) so
        # the sensor accumulates near-zero during the day and a few watts at
        # night — NOT solar generation.  is_solar_breaker bypasses the fragile
        # period-counter detection (_detect_energy_key) used for v1 panels.
        _is_solar = _v2_solar_signal or _is_confirmed_solar or _imp_valid
        entities_to_add.append(
            LDATADailyUsageSensor(coordinator, breaker_data, False, "",
                                  is_solar_breaker=_is_solar)
        )

        # Breaker Daily Import sensor
        if _imp_valid or _v2_solar_signal or _import_fallback:
            entities_to_add.append(
                LDATADailyUsageSensor(coordinator, breaker_data, False, "",
                                      breaker_energy_key="import")
            )
        entities_to_add.append(
            LDATAOutputSensor(coordinator, breaker_data, SENSOR_TYPES[POWER])
        )
        entities_to_add.append(
            LDATAOutputSensor(coordinator, breaker_data, SENSOR_TYPES[CURRENT])
        )
        # Breaker Lifetime Import sensor
        if _imp_valid or _v2_solar_signal or _import_fallback:
            entities_to_add.append(
                LDATABreakerEnergyUsageSensor(coordinator, breaker_data, SENSOR_TYPES[IMPORT])
            )
        entities_to_add.append(
            LDATABreakerEnergyUsageSensor(coordinator, breaker_data, SENSOR_TYPES[CONSUMPTION])
        )
        # Diagnostic sensors
        entities_to_add.append(
            LDATABreakerOperationalStateSensor(coordinator, breaker_data)
        )
        entities_to_add.append(
            LDATABreakerStateSensor(coordinator, breaker_data)
        )
        entities_to_add.append(
            LDATABreakerBleRSSISensor(coordinator, breaker_data)
        )
        entities_to_add.append(
            LDATABreakerPositionSensor(coordinator, breaker_data)
        )

    for panel in coordinator.data.get("panels", []):
        entity_data = {}
        entity_data["id"] = panel["serialNumber"]
        entity_data["name"] = panel["name"]
        entity_data["serialNumber"] = panel["serialNumber"]
        entity_data["model"] = panel["model"]
        entity_data["hardware"] = "LDATA"
        entity_data["firmware"] = panel["firmware"]
        entity_data["poles"] = 2
        entity_data["voltage"] = panel["voltage"]
        entity_data["voltage1"] = panel["voltage1"]
        entity_data["voltage2"] = panel["voltage2"]
        entity_data["frequency"] = panel["frequency"]
        entity_data["frequency1"] = panel["frequency1"]
        entity_data["frequency2"] = panel["frequency2"]
        entity_data["data"] = panel
        
        entities_to_add.append(
            LDATADailyUsageSensor(
                coordinator, entity_data, True, which_panel=panel["id"]
            )
        )
        entities_to_add.append(
            LDATADailyUsageSensor(
                coordinator, entity_data, True, which_panel=panel["id"],
                panel_energy_key="import"
            )
        )
        entities_to_add.append(
            LDATATotalUsageSensor(
                coordinator, entity_data, SENSOR_TYPES[POWER], which_leg="both"
            )
        )
        entities_to_add.append(
            LDATATotalUsageSensor(
                coordinator, entity_data, SENSOR_TYPES[CURRENT], which_leg="both"
            )
        )
        entities_to_add.append(
            LDATAPanelOutputSensor(
                coordinator, entity_data, SENSOR_TYPES[FREQUENCY], which_leg="1"
            )
        )
        entities_to_add.append(
            LDATAPanelOutputSensor(
                coordinator, entity_data, SENSOR_TYPES[FREQUENCY], which_leg="2"
            )
        )
        entities_to_add.append(
            LDATAPanelOutputSensor(
                coordinator, entity_data, SENSOR_TYPES[VOLTAGE], which_leg="1"
            )
        )
        entities_to_add.append(
            LDATAPanelOutputSensor(
                coordinator, entity_data, SENSOR_TYPES[VOLTAGE], which_leg="2"
            )
        )
        
        # Panel diagnostic sensors
        # An LDATA hub on Ethernet reports rssi: null and has no Wi-Fi signal
        # to show, so don't create a sensor that can never have a value, and
        # drop the entity an earlier version created for it. Only while the
        # panel is connected: an offline Wi-Fi hub can report no RSSI too, and
        # removing its entity would throw away the user's name/area/settings.
        wired_ldata_hub = (
            panel.get("panel_type") == "LDATA"
            and panel.get("rssi") is None
            and panel.get("connected")
        )
        if not wired_ldata_hub:
            entities_to_add.append(
                LDATAPanelWifiRSSISensor(coordinator, entity_data)
            )
        else:
            _remove_registry_entry(
                f"{coordinator.unique_id_prefix}-ldata_{entity_data['id']}_wifi_rssi"
            )

        entity_data_leg1 = {**entity_data, "poles": 1, "position": 1}
        entities_to_add.append(
            LDATATotalUsageSensor(
                coordinator, entity_data_leg1, SENSOR_TYPES[POWER], which_leg="1"
            )
        )
        entities_to_add.append(
            LDATATotalUsageSensor(
                coordinator, entity_data_leg1, SENSOR_TYPES[CURRENT], which_leg="1"
            )
        )
        
        entity_data_leg2 = {**entity_data, "poles": 1, "position": 3}
        entities_to_add.append(
            LDATATotalUsageSensor(
                coordinator, entity_data_leg2, SENSOR_TYPES[POWER], which_leg="2"
            )
        )
        entities_to_add.append(
            LDATATotalUsageSensor(
                coordinator, entity_data_leg2, SENSOR_TYPES[CURRENT], which_leg="2"
            )
        )

    add_entities_grouped_by_panel(config_entry, async_add_entities, entities_to_add)

    # ── Decora Smart Wi-Fi device sensors ──
    enable_decora = config_entry.options.get(
        ENABLE_DECORA,
        config_entry.data.get(ENABLE_DECORA, ENABLE_DECORA_DEFAULT),
    )
    if enable_decora:
        decora_entities = []
        for dev_id, dev_data in coordinator.data.get("decora_devices", {}).items():
            decora_entities.append(DecoraSignalSensor(coordinator, dev_data))
            # GFCI fault status enum sensor
            if dev_data.get("model") in DECORA_MODELS_GFCI:
                decora_entities.append(DecoraGFCIStatusSensor(coordinator, dev_data))

        add_entities_grouped_by_decora_room(config_entry, async_add_entities, decora_entities)


class _DailyEnergySensorMixin:
    """Shared TOTAL_INCREASING config, jitter-clamp, and monotonic-guard logic.

    Used by both LDATADailyUsageSensor (breaker/panel-total) and
    LDATACTDailyUsageSensor (CT). Their hw-counter/power×time update state
    machines differ enough (different data sources, different re-baseline
    rules) that they stay separate — only the display-layer clamp and the
    backwards-jump guard are truly identical between them.
    """

    _attr_state_class = SensorStateClass.TOTAL_INCREASING
    _attr_device_class = SensorDeviceClass.ENERGY
    _attr_native_unit_of_measurement = UnitOfEnergy.KILO_WATT_HOUR

    # The _last_date that _last_reported was reported under.
    _last_reported_date: datetime.date | None = None

    async def async_added_to_hass(self) -> None:
        """Seed the jitter clamp with the restored state.

        The subclasses restore _state and _last_date before calling super(),
        which runs this. LDATABaseEntity then runs the first update right
        away when the coordinator has data. Without a reported value from
        the restore, that update's 1.30 after a recorded 1.32 would reach
        HA as a decrease. A restored _last_date from an earlier day still
        lets the day's reset through.
        """
        if self._state is not None:
            # The recorded state, if the subclass restored a more precise
            # one: that is what Home Assistant last reported.
            recorded = getattr(self, "_restored_reported", None)
            self._last_reported = round(self._state if recorded is None else recorded, 2)
            self._last_reported_date = self._last_date
        await super().async_added_to_hass()

    @property
    def _accept_next_value(self) -> bool:
        """Flag the reset_energy_baseline service sets on every reset."""
        return self._accept_next_value_flag

    @_accept_next_value.setter
    def _accept_next_value(self, value: bool) -> None:
        # The service sets this True for a full reset and False with a forced
        # value. Either way the state it leaves is deliberate, so the jitter
        # clamp in native_value must not hold it back.
        self._accept_next_value_flag = value
        self._last_reported = None

    @property
    def native_value(self) -> StateType:
        """Return the used kilowatts of the device."""
        if self._state is not None:
            val = round(self._state, 2)
            # TOTAL_INCREASING clamp: never report a decrease within a day.
            # Hardware counter jitter (e.g. 21.31→21.30) or rounding can
            # cause tiny dips that trigger HA recorder warnings.
            # Only hold back genuinely tiny dips (hardware/rounding jitter,
            # e.g. 21.31 -> 21.30). Any larger drop is a real change — a
            # legitimate mid-day correction — and must be reported, not
            # frozen at a stale high value.
            # A new day (_last_date changed) is never clamped: the day's
            # reset must reach HA, which handles it natively for
            # TOTAL_INCREASING. Held back, a day that ended at <= 0.05 kWh
            # would carry its total into the next day, and HA would miss
            # that much of the new day's energy.
            if (
                self._last_reported is not None
                and val < self._last_reported
                and self._last_date == self._last_reported_date
                and (self._last_reported - val) <= _DAILY_JITTER_EPSILON_KWH
            ):
                return self._last_reported  # Jitter — hold previous value
            self._last_reported = val
            self._last_reported_date = self._last_date
            return val
        return 0.0

    def _apply_monotonic_guard(
        self, daily: float, *, label: str = "consumption", extra_log_context: str = ""
    ) -> float | None:
        """Reject a daily-energy update that would look like a backwards jump.

        Daily energy can only increase within the same day. Returns the
        accepted `daily` value, or None if this update should be skipped this
        cycle (a stale/bad reading is suspected). Auto-releases after 5
        minutes of sustained rejection, in case the drop turns out to be a
        real correction rather than transient bad data.
        """
        if not (
            self._state is not None
            and self._state > 0.5
            and daily < self._state - 0.05
        ):
            if self._monotonic_reject_since is not None:
                self._monotonic_reject_since = None
            return daily

        now = time.monotonic()
        if self._monotonic_reject_since is None:
            self._monotonic_reject_since = now
        elapsed = now - self._monotonic_reject_since
        if elapsed < 300:
            if _log_data_warnings_enabled(self.coordinator):
                _LOGGER.debug(
                    "Rejecting stale %s for %s: daily would decrease %.2f -> %.2f%s",
                    label, self.entity_id, self._state, daily, extra_log_context
                )
            return None

        if _log_data_warnings_enabled(self.coordinator):
            _LOGGER.warning(
                "Releasing monotonic guard for %s after %.0fs: %.2f -> %.2f",
                self.entity_id, elapsed, self._state, daily
            )
        self._monotonic_reject_since = None
        return daily


class LDATADailyUsageSensor(_DailyEnergySensorMixin, LDATAEntity, SensorEntity, RestoreEntity):
    """Sensor that tracks daily usage for an LDATA device.
    
    Dual-mode operation:
    1. Hardware counters (primary): Uses energyConsumption lifetime kWh totals.
       Daily energy = current_consumption - midnight_baseline.
       Available on firmware 2.0+ panels.
    2. Power×time integration (fallback): For older firmware without hardware
       counters. Integrates power over time with configurable gap handling.
    
    Mode is auto-detected per panel based on whether energyConsumption data
    is available.
    """

    def __init__(
        self, coordinator: LDATAUpdateCoordinator, data, panelTotal, which_panel: str,
        panel_energy_key: str = "consumption",
        breaker_energy_key: str = "",
        is_solar_breaker: bool = False,
    ) -> None:
        """Init sensor."""
        self.panel_total = panelTotal
        self._panel_energy_key: str = panel_energy_key
        # Must be set before super().__init__() — ldata_entity calls name_suffix
        # during construction to build the entity name.
        self._is_forced_import: bool = False
        self._energy_key: str | None = None
        if not panelTotal and breaker_energy_key:
            self._energy_key = breaker_energy_key
            self._is_forced_import = (breaker_energy_key == "import")
        # True when this consumption sensor belongs to a solar/generator breaker.
        # Used in PXT mode to track inverter standby draw (max(-power, 0)) instead
        # of abs(power), bypassing the unreliable period-counter detection.
        self._is_solar_breaker: bool = is_solar_breaker
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        self._state: float | None = None
        self._last_reported: float | None = None  # Monotonic clamp for TOTAL_INCREASING
        self.panel_id = which_panel
        # --- Hardware counter mode ---
        self._midnight_baseline: float | None = None
        self._last_date: datetime.date | None = None
        # --- Power×time fallback mode ---
        self._last_update_time: float | None = None  # time.monotonic() of the last update
        self._last_power: float | None = None  # Last known power in watts
        # (time.monotonic(), watts) when the counters last moved this sensor,
        # for the catch-up when the panel is demoted to power×time.
        self._counter_reading: tuple[float, float] | None = None
        # Track which mode this sensor is using (set on first update)
        self._use_hw_counters: bool | None = None
        # Consecutive None readings from _get_breaker_consumption — used to
        # distinguish transient reconnect glitches from genuine hw counter loss.
        self._consecutive_none: int = 0
        # Manual override: set via ldata.reset_energy_baseline service
        self._accept_next_value: bool = False
        self._consecutive_decrease: int = 0
        # Monotonic-guard timeout: set when a backwards-jump is first detected
        self._monotonic_reject_since: float | None = None
        # LDATA consumption: the energy-ledger daily total this state last
        # caught up to (see _update_hourly).
        self._ledger_ref: float | None = None
        # The recorded state when an unrounded one was restored (see
        # _restore_ledger_state), for the jitter clamp.
        self._restored_reported: float | None = None
        # Cancels the update scheduled after a day reset (see _update_hourly).
        self._reset_follow_up: CALLBACK_TYPE | None = None

    async def async_added_to_hass(self) -> None:
        """Handle entity which is added to hass to restore state on startup."""
        # Restore saved state BEFORE calling super(). CoordinatorEntity registers
        # _handle_coordinator_update as a listener and fires it immediately when
        # coordinator already has data. Without pre-restoring here, _state_update
        # runs with _midnight_baseline=None, overwrites it with the current counter
        # value, and the daily total resets to 0.
        if last_state := await self.async_get_last_state():
            if last_state.state in (STATE_UNAVAILABLE, STATE_UNKNOWN):
                _LOGGER.warning(
                    "Restore for %s: last recorded state was '%s' — daily total "
                    "could not be restored across this restart and will "
                    "re-baseline from the next reading.",
                    self.entity_id, last_state.state
                )
            else:
                try:
                    restored = _recorded_kwh(last_state)
                    # Clamp implausible restored values (e.g. a corrupted recorder
                    # entry) to the same sanity range live updates are held to.
                    self._state = max(0.0, min(restored, MAX_DAILY_ENERGY_KWH))
                except (ValueError, TypeError):
                    pass

            attrs = last_state.attributes or {}
            try:
                self._midnight_baseline = float(attrs["midnight_baseline"])
            except (KeyError, ValueError, TypeError):
                self._midnight_baseline = None
            if attrs.get("use_hw_counters") is False:
                # Saved while the sensor was on power×time: the baseline is
                # from an earlier counter reading, not from today's start, and
                # would add what the counters passed since (see _state_update).
                # The counter path derives a new one from the restored state.
                self._midnight_baseline = None
            if date_str := attrs.get("last_date"):
                try:
                    self._last_date = datetime.date.fromisoformat(date_str)
                except (ValueError, TypeError):
                    self._last_date = None
            # _last_update_time is intentionally NOT restored across a restart
            # (matches LDATACTDailyUsageSensor) — restoring it would expose the
            # entire HA-downtime window to gap-handling policy on the very next
            # update, and in EXTRAPOLATE/AVERAGE mode could inject a large
            # one-shot energy delta for time HA was simply offline. The next
            # pxt update instead establishes a fresh baseline with no delta.
            # NOTE: _use_hw_counters is intentionally NOT restored.
            # Mode is re-detected on first update so that firmware changes
            # (e.g. v1 → v2) and code fixes take effect immediately after
            # an HA restart without stale cached mode overriding the detection.
            if "energy_key" in attrs:
                self._energy_key = attrs["energy_key"]
            try:
                self._ledger_ref = float(attrs["ledger_ref"])
            except (KeyError, ValueError, TypeError):
                self._ledger_ref = None
            if self._ledger_ref is not None and self._state is not None:
                await self._restore_ledger_state()

        await super().async_added_to_hass()

    async def _restore_ledger_state(self) -> None:
        """Restore the unrounded state of a ledger-backed daily sensor.

        The state follows the ledger's daily total exactly (it is set to it
        at each day's reset and then grows by the ledger's increments), so
        it must come back exactly, not as the recorded value rounded to
        0.01 kWh. Since this version the unrounded state is saved with the
        restore data. A state saved before (no restore data) that is within
        _DAILY_JITTER_EPSILON_KWH of its ledger_ref is taken as that ledger
        total: the difference is rounding, of this restart and earlier ones
        on the same day. A larger difference (the first day under the
        ledger keeps the state it had before it) is kept.
        The recorded value is still what the jitter clamp compares the next
        state with, so a state restored just below it is not reported as
        a decrease.
        """
        recorded = self._state
        exact = await _restored_ledger_state(self, self._ledger_ref)
        if exact is not None:
            self._state = max(0.0, min(exact, MAX_DAILY_ENERGY_KWH))
        elif abs(recorded - self._ledger_ref) <= _DAILY_JITTER_EPSILON_KWH:
            self._state = self._ledger_ref
        self._restored_reported = recorded

    @property
    def extra_restore_state_data(self) -> ExtraStoredData | None:
        """Return the unrounded state of a ledger-backed daily sensor (see _restore_ledger_state)."""
        return _ledger_extra_data(self._state, self._ledger_ref)

    async def async_will_remove_from_hass(self) -> None:
        """Cancel a pending day-reset follow-up."""
        if self._reset_follow_up is not None:
            self._reset_follow_up()
            self._reset_follow_up = None
        await super().async_will_remove_from_hass()

    def _schedule_reset_follow_up(self) -> None:
        """Run an update shortly after a day reset to 0 has been written.

        It adds the new day's ledger total without waiting for a coordinator
        update, which can be up to HA_INFORM_RATE_MAX away and stops while
        the WebSocket is down. A scheduled call runs only after the current
        update returned, so also after the state Home Assistant writes once
        it added the entity.
        """
        if self.hass is None or self._reset_follow_up is not None:
            return

        @callback
        def _follow_up(_now: datetime.datetime) -> None:
            self._reset_follow_up = None
            self._state_update()

        self._reset_follow_up = async_call_later(
            self.hass, _DAILY_RESET_FOLLOW_UP_S, _follow_up
        )

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return extra attributes for state restoration."""
        attributes = super().extra_state_attributes
        attributes["midnight_baseline"] = self._midnight_baseline
        attributes["last_date"] = self._last_date.isoformat() if self._last_date else None
        attributes["use_hw_counters"] = self._use_hw_counters
        attributes["energy_key"] = self._energy_key
        attributes["panel_energy_key"] = self._panel_energy_key
        if self._ledger_ref is not None:
            attributes["ledger_ref"] = self._ledger_ref
        return attributes

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        if (self.panel_total and self._panel_energy_key == "import") or self._is_forced_import:
            return "Daily Import"
        return "Daily Consumption"

    @property
    def unique_id_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's unique ID."""
        if (self.panel_total and self._panel_energy_key == "import") or self._is_forced_import:
            return "todaymw_import"
        return "todaymw"

    def _detect_energy_key(self) -> str:
        """Detect whether this breaker is solar (uses import) or normal (uses consumption).
        
        Solar breakers have energyImport >> energyConsumption.
        Normal breakers have energyConsumption >> energyImport.
        """
        if breakers := self.coordinator.data.get("breakers"):
            if breaker := breakers.get(self.breaker_data["id"]):
                imp = float(breaker.get("import", 0) or 0)
                cons = float(breaker.get("consumption", 0) or 0)
                if imp > cons and imp > 1.0:
                    _LOGGER.info(
                        "Daily sensor %s: detected as solar breaker "
                        "(import=%.1f >> consumption=%.1f) — using energyImport",
                        self.entity_id, imp, cons
                    )
                    return "import"
        return "consumption"

    def _get_breaker_consumption(self, breaker_id: str) -> float | None:
        """Get the current lifetime energy counter for a breaker, or None if unavailable.
        
        Uses energyImport for solar breakers, energyConsumption for normal breakers.
        Returns None for zero values when the breaker hasn't been seen yet,
        since none_to_zero converts missing values to 0.0 during parse_panels
        or reconnect — a false reading, not a real counter.
        """
        if breakers := self.coordinator.data.get("breakers"):
            if breaker := breakers.get(breaker_id):
                key = self._energy_key or "consumption"
                val = breaker.get(key)
                if val is not None:
                    try:
                        fval = float(val)
                        # Reject near-zero values when baseline is well above zero.
                        # The bandwidth toggle (1→0→1) causes transient null/near-zero
                        # readings for both energyConsumption and energyImport — this
                        # guard covers both keys since _energy_key selects which field
                        # is read.  A genuine counter can't drop from >1 kWh to <1 kWh
                        # between poll cycles.
                        if fval < 1.0 and self._midnight_baseline and self._midnight_baseline > 1.0:
                            return None
                        return fval
                    except (ValueError, TypeError):
                        pass
        return None

    def _detect_mode(self) -> bool:
        """Detect whether to use hardware counters or power×time fallback.

        Returns True for hardware counters, False for power×time.

        On firmware 2.x panels _panel_has_hw_counters is always False because
        energyConsumption changed to a period counter (resets with bandwidth
        toggle) and energyImport cannot reliably represent daily load-breaker
        consumption.  All daily energy sensors on v2+ panels therefore use
        power×time integration regardless of the energy key.
        """
        # Defer to the service's per-panel hw-counter flag.
        # parse_panels() sets this False for all v2+ panels.
        if hasattr(self.coordinator, '_service') and self.coordinator._service:
            return self.coordinator._service.panel_has_hw_counters(self.panel_id)
        # Service unavailable — default to power×time (safe fallback).
        # The old fallback of consumption > 0 is removed: in v2 firmware
        # energyConsumption is a period counter that is non-zero between polls,
        # which would incorrectly trigger hw-counter mode.
        return False

    def _hourly_ledger(self):
        """Return the energy ledger if this sensor follows LDATA hourly deltas."""
        if self._is_forced_import or (self.panel_total and self._panel_energy_key != "consumption"):
            return None
        panel_id = self.panel_id if self.panel_total else self.breaker_data.get("panel_id")
        return _hourly_energy_ledger(self.coordinator, panel_id)

    def _ledger_daily(self, ledger, day) -> float | None:
        """Return this sensor's ledger kWh for ``day``, or None without ledger data."""
        if self.panel_total:
            values = [
                ledger.daily(_ledger_key(b), day)
                for b in self.coordinator.data.get("breakers", {}).values()
                if b.get("panel_id") == self.panel_id
            ]
            values = [v for v in values if v is not None]
            return sum(values) if values else None
        return ledger.daily(_ledger_key(self.breaker_data), day)

    def ledger_reset(self) -> str | None:
        """Reset a ledger-backed daily sensor; return None if not ledger-backed.

        The ledger is built from hourly deltas and is not affected by a
        panel factory reset, so there are no counters or guards to clear.
        The state is set to the ledger's total for the current ledger day,
        and _ledger_ref to the same value, so the sensor keeps following
        the ledger from there. Zeroing the state instead would drop the
        energy already used today until the next 01:00 rollover.
        """
        ledger = self._hourly_ledger()
        if ledger is None:
            return None
        was = f"{self._state:.2f}" if self._state is not None else "?"
        day = current_daily_date(time.time())
        value = self._ledger_daily(ledger, day)
        if value is None:
            return f"daily follows the energy ledger, no ledger data yet (left at {was} kWh)"
        self._state = value
        self._ledger_ref = value
        self._last_date = day
        # A deliberate value: the jitter clamp in native_value must not hold
        # back a ledger total up to 0.05 kWh below the current state.
        self._last_reported = None
        self.async_write_ha_state()
        return f"daily set to the energy ledger total for {day} ({value:.2f} kWh, was {was} kWh)"

    def _update_hourly(self, ledger) -> None:
        """Daily consumption from the LDATA energy ledger.

        Energy is booked on the local date of the hour it was used in, and
        the last hour of a day arrives just after 00:00, so the sensor moves to
        the new date at 01:00. Within a day the state only grows by ledger
        increments, so the restored value of the first day after an upgrade
        never drops.

        A new day always reaches Home Assistant as a reset to 0. Normally
        the new day has no stored energy yet at the first update after
        01:00 (the 01:00 burst is stored after that update), so the
        state is 0 anyway. When it already has energy (Home Assistant was
        down across 01:00, or a lifetime counter added energy to the 00:00
        hour), the state is still 0 for this update and the next update
        (scheduled a second later, or a coordinator update before it)
        adds the day's ledger total: the recorder only takes a drop to
        below 90 % of the previous state as a new cycle, so going straight
        from yesterday's total to a value at or above 90 % of it would lose
        the new day's energy from the long-term statistics. The 0 is not
        written from here as a separate state: after a restart this update
        runs inside async_added_to_hass, where Home Assistant drops state
        writes, and only the state left after it is written.
        """
        day = current_daily_date(time.time())
        value = self._ledger_daily(ledger, day)
        if value is None:
            return

        if (
            self._last_date is not None
            and self._last_date < day
            and self._state is not None
            and self._state > 0
            and value > 0
        ):
            self._state = 0.0
            self._ledger_ref = 0.0
            self._last_date = day
            self._schedule_reset_follow_up()
            return

        if (
            self._ledger_ref is None
            and self._state is not None
            and self._last_date is not None
            and self._last_date > day
        ):
            # First update after an upgrade between 00:00 and 01:00: the old
            # code already reset at midnight and counted the 23:00 hour, which
            # is still yesterday's here. Keep the restored state.
            pass
        elif self._last_date != day or self._state is None:
            self._state = value
        elif self._ledger_ref is not None and value >= self._ledger_ref:
            # The state keeps its difference to the ledger total (0 except
            # on the first day under the ledger), without float drift.
            offset = self._state - self._ledger_ref
            self._state = value if abs(offset) < _LEDGER_OFFSET_EPSILON_KWH else value + offset
        elif self._ledger_ref is None and value > self._state:
            # First reading under the ledger on this day: the ledger booked
            # every hour of the day, also those before the panel switched to
            # it, while this sensor may have missed some (a panel still on
            # the lifetime counter path reads hourly deltas as counters).
            # Take the ledger's total when it is higher; a higher restored
            # state (an upgrade's) is kept.
            self._state = value
        # else: first reading under the ledger on this day with a state at or
        # above its total, or a lower ledger total (a breaker left the
        # panel) — keep the current state.
        self._ledger_ref = value
        self._last_date = day

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        if not self.coordinator.data:
            return

        try:
            if (ledger := self._hourly_ledger()) is not None:
                self._counter_reading = None
                self._update_hourly(ledger)
                self.async_write_ha_state()
                return
            # Not following the ledger (any more): the next time it does,
            # it continues from the state of that moment.
            self._ledger_ref = None

            # Auto-detect mode on first update
            if self._use_hw_counters is None:
                self._use_hw_counters = self._detect_mode()
                if self._use_hw_counters:
                    _LOGGER.debug("Daily sensor %s: using hardware energy counters", self.entity_id)
                else:
                    _LOGGER.debug("Daily sensor %s: using power×time fallback", self.entity_id)
            elif self._use_hw_counters and not self._detect_mode():
                # The service stopped trusting this panel's hardware counters
                # (they did not behave like lifetime counters). Today's
                # accumulated state is kept and power×time continues from it.
                self._use_hw_counters = False
                self._consecutive_none = 0
                _LOGGER.debug(
                    "Daily sensor %s: panel hardware counters no longer trusted "
                    "— switching to power×time fallback", self.entity_id
                )

            if not self._use_hw_counters:
                # Power×time does not use the baseline and does not keep it
                # up to date. One left from the counters would be old when the
                # counters are used again (after a restart), and the next
                # update would add everything they passed since to today.
                self._midnight_baseline = None

            # Auto-detect energy key on first update (solar vs normal breaker)
            if self._energy_key is None and not self.panel_total:
                self._energy_key = self._detect_energy_key()

            today = dt_util.now().date()
            is_new_day = self._last_date is not None and self._last_date != today

            if self._use_hw_counters:
                state = self._state
                if self.panel_total:
                    day_started = self._update_panel_total_hw(today, is_new_day)
                else:
                    day_started = self._update_single_breaker_hw(today, is_new_day)
                if self._state != state:
                    self._stamp_counter_reading()
            else:
                if self.panel_total:
                    day_started = self._update_panel_total_pxt(today, is_new_day)
                else:
                    day_started = self._update_single_breaker_pxt(today, is_new_day)

            # The update helpers return True once they have started a new
            # day. Without a usable reading (null counters at midnight, a
            # missing breaker) they return before that: _last_date then stays
            # on the previous day, so the next update starts the day instead
            # of counting on from yesterday's total.
            if not is_new_day or day_started:
                self._last_date = today
        except Exception:
            if _log_warnings_enabled(self.coordinator):
                _LOGGER.exception("Error updating daily usage sensor for %s", self.entity_id)
        self.async_write_ha_state()

    # ── Hardware counter mode ────────────────────────────────────────────

    def _update_single_breaker_hw(self, today: datetime.date, is_new_day: bool) -> bool | None:
        """Update daily energy for a single breaker using hardware counter.
        
        Uses energyImport for solar breakers, energyConsumption for normal
        breakers (auto-detected via _energy_key).
        """
        consumption = self._get_breaker_consumption(self.breaker_data["id"])
        if consumption is None:
            self._consecutive_none += 1
            if self._consecutive_none >= HW_COUNTER_NONE_TOLERANCE:
                self._use_hw_counters = False
                self._consecutive_none = 0
                _LOGGER.warning(
                    "Hardware counter unavailable for %s after %d consecutive reads "
                    "— switching to power×time fallback",
                    self.entity_id, HW_COUNTER_NONE_TOLERANCE
                )
            else:
                if _log_data_warnings_enabled(self.coordinator):
                    _LOGGER.debug(
                        "Transient None for %s (count=%d/%d) — skipping update",
                        self.entity_id, self._consecutive_none, HW_COUNTER_NONE_TOLERANCE
                    )
            return

        self._consecutive_none = 0

        if is_new_day:
            if consumption < 1.0:
                # energyConsumption is null/0 at midnight — bandwidth toggle hasn't
                # run yet.  Defer baseline to the first real REST poll value so we
                # don't set baseline=0 and lose the morning's energy to a
                # MAX_DAILY_ENERGY_KWH re-baseline when the real value arrives.
                self._midnight_baseline = None
                self._state = 0.0
                return True

            self._midnight_baseline = consumption
            self._state = 0.0
            return True

        if self._midnight_baseline is None:
            # Deferred from midnight (null CT values) or lost on restart.
            if self._state is not None:
                # _state already reflects today's accumulated total (e.g.
                # restored after an HA restart) — derive the baseline from
                # it instead of wiping the daily total back to 0.
                self._midnight_baseline = consumption - self._state
            else:
                # First real poll value becomes the baseline.
                self._midnight_baseline = consumption
                self._state = 0.0
            return

        daily = consumption - self._midnight_baseline
        if daily < 0:
            if _log_data_warnings_enabled(self.coordinator):
                _LOGGER.debug(
                    "Skipping negative daily for %s: consumption=%.3f "
                    "< baseline=%.3f — waiting for correction",
                    self.entity_id, consumption, self._midnight_baseline
                )
            return

        if daily > MAX_DAILY_ENERGY_KWH:
            if _log_data_warnings_enabled(self.coordinator):
                _LOGGER.warning(
                    "Daily energy %.1f kWh for %s exceeds sanity cap (%.0f kWh) "
                    "— likely corrupted baseline (%.3f). Re-baselining.",
                    daily, self.entity_id, MAX_DAILY_ENERGY_KWH, self._midnight_baseline
                )
            self._midnight_baseline = consumption
            daily = 0.0

        daily = self._apply_monotonic_guard(
            daily,
            extra_log_context=f" (consumption={consumption:.3f}, baseline={self._midnight_baseline:.3f})"
        )
        if daily is None:
            return

        self._state = daily

    def _update_panel_total_hw(self, today: datetime.date, is_new_day: bool) -> bool | None:
        """Update daily energy for the panel total by summing all lifetime counters.
        
        This relies natively on the monotonic guard to protect against partial sums 
        (e.g., if a CT/breaker temporarily drops to 0.0, the sum drops, and the guard 
        holds the daily total steady).
        """
        key = self._panel_energy_key
        
        # 1. Check if we should use CTs instead of breakers
        cts = self.coordinator.data.get("cts", {})
        panel_cts = {b_id: b_data for b_id, b_data in cts.items() if b_data.get("panel_id") == self.panel_id}
        
        if panel_cts:
            data_to_sum = panel_cts
        else:
            breakers = self.coordinator.data.get("breakers", {})
            data_to_sum = {b_id: b_data for b_id, b_data in breakers.items() if b_data.get("panel_id") == self.panel_id}

        if not data_to_sum:
            return

        # Sum the current lifetime counters of all underlying entities
        current_lifetime_sum = 0.0
        for b_id, b_data in data_to_sum.items():
            val = b_data.get(key)
            if val is not None:
                try:
                    fval = float(val)
                    current_lifetime_sum += fval
                except (ValueError, TypeError):
                    pass

        # ─── Standard Single-Baseline Logic ───
        if is_new_day:
            if current_lifetime_sum < 1.0:
                # CT/breaker energy counters return 0 at midnight — the bandwidth
                # toggle hasn't run yet so energyConsumption is still null/0.
                # Setting baseline=0 here would cause a massive spike (e.g. 14000+
                # kWh) when the first real CT poll arrives, tripping the
                # MAX_DAILY_ENERGY_KWH re-baseline and losing the entire morning.
                # Defer: leave baseline=None so it is set by the first real poll
                # value after midnight.  We lose at most one CT poll interval
                # (~5 min) of morning data, which is acceptable.
                self._midnight_baseline = None
                self._state = 0.0
                _LOGGER.debug(
                    "New-day baseline deferred for %s — CT/breaker sum is %.3f "
                    "(pre-toggle null). Baseline will be set on first real poll.",
                    self.entity_id, current_lifetime_sum,
                )
                return True

            self._midnight_baseline = current_lifetime_sum
            self._state = 0.0
            return True

        if self._midnight_baseline is None:
            # Baseline was deferred (CT null at midnight) or lost on restart.
            if self._state is not None:
                # _state already reflects today's accumulated total (e.g.
                # restored after an HA restart) — derive the baseline from
                # it instead of wiping the daily total back to 0.
                self._midnight_baseline = current_lifetime_sum - self._state
                _LOGGER.debug(
                    "Deferred midnight baseline set for %s at %.3f "
                    "(preserving restored state %.3f)",
                    self.entity_id, self._midnight_baseline, self._state,
                )
            else:
                self._midnight_baseline = current_lifetime_sum
                self._state = 0.0
                _LOGGER.debug(
                    "Deferred midnight baseline set for %s at %.3f",
                    self.entity_id, current_lifetime_sum,
                )
            return

        daily = current_lifetime_sum - self._midnight_baseline
        
        if daily < 0:
            if _log_data_warnings_enabled(self.coordinator):
                _LOGGER.debug(
                    "Skipping negative daily for %s: sum=%.3f "
                    "< baseline=%.3f — waiting for correction",
                    self.entity_id, current_lifetime_sum, self._midnight_baseline
                )
            return

        if daily > MAX_DAILY_ENERGY_KWH:
            # Most likely cause: midnight baseline was 0 (CT null before first
            # bandwidth toggle) and the deferred-baseline path above wasn't reached
            # yet.  Re-baseline to current so accumulation starts from now.
            _LOGGER.warning(
                "Panel total daily %.1f kWh for %s exceeds sanity cap (%.0f kWh) "
                "— midnight baseline (%.3f) was likely set before CT values were "
                "available. Re-baselining to %.3f; today's data starts from now.",
                daily, self.entity_id, MAX_DAILY_ENERGY_KWH,
                self._midnight_baseline, current_lifetime_sum,
            )
            self._midnight_baseline = current_lifetime_sum
            daily = 0.0

        # Panel daily total can only increase within the same day. This also
        # naturally protects against partial sums if a CT/breaker temporarily
        # drops to 0.0.
        daily = self._apply_monotonic_guard(daily, label="panel total")
        if daily is None:
            return

        self._state = daily

    def _update_single_breaker_pxt(self, today: datetime.date, is_new_day: bool) -> bool | None:
        """Update daily energy for a single breaker using power×time integration.

        Power direction handling for bidirectional (solar/import) breakers:
          • _is_forced_import = True  → Daily Import sensor.
            The LDATA panel reports positive watts when the breaker feeds power
            INTO the panel bus (solar generation).  Clamp to max(power, 0) so
            that inverter standby draw (negative watts) does not corrupt the
            daily solar total.

          • _is_solar_breaker = True (or _energy_key == "import" on v1 auto-detect)
            → Daily Consumption sensor on a solar breaker.
            Tracks inverter standby draw: power pulled FROM the panel bus through
            the breaker (negative watts direction, typically near 0 W during the day).
            Clamped to max(-power, 0) so solar generation (positive watts) is never
            counted as consumption.
            _is_solar_breaker is set from branchType / confirmed_solar at setup time,
            bypassing the unreliable period-counter ratio used by _detect_energy_key.

          • Neither flag set → regular load breaker.
            Always consumes from the panel (positive watts).
            abs() handles the rare firmware transient that briefly sends a negative
            value for a load breaker.
        """
        new_data = self.coordinator.data.get("breakers", {}).get(self.breaker_data["id"])
        if not new_data:
            return

        current_power = self._single_breaker_power(new_data)
        if current_power is None:
            return

        now = time.monotonic()
        options = self.coordinator.config_entry.options
        offline = is_source_offline(self.coordinator, {**self.breaker_data, **new_data})

        if is_new_day:
            # Midnight passes for an offline breaker too: the day starts at 0
            # and counts on once it reports again.
            self._counter_reading = None
            self._state = 0.0
            if offline:
                _pause_integration(self)
            else:
                self._last_update_time = now
                self._last_power = current_power
            return True

        if offline:
            _pause_integration(self)
            return

        if self._last_update_time is None or self._state is None:
            # First pxt run after startup or a hw→pxt mode switch.
            # Preserve any restored _state (hw-counter or prior pxt session) —
            # both represent today's accumulated energy and should NOT be wiped.
            # Only initialise to 0 if there is genuinely no prior state at all.
            # After a switch, the time since the counters last moved the state
            # is made up once (see _catch_up_pxt).
            service = getattr(self.coordinator, "_service", None)
            added = _catch_up_pxt(
                self,
                current_power,
                lambda span: (
                    service.max_plausible_energy_kwh({**self.breaker_data, **new_data}, span)
                    if service is not None else 0.0
                ),
            )
            if self._state is None:
                self._state = 0.0
            elif added > 0:
                _log_catch_up(self, added)
                self._state += added
            self._last_update_time = now
            self._last_power = current_power
            return

        time_span = now - self._last_update_time
        if time_span <= 0:
            return

        self._state = _calc_pxt_energy(
            time_span, self._last_power, current_power,
            self._state or 0.0,
            options, self.entity_id,
            _log_data_warnings_enabled(self.coordinator),
        )
        self._last_update_time = now
        self._last_power = current_power

    def _update_panel_total_pxt(self, today: datetime.date, is_new_day: bool) -> bool | None:
        """Update daily energy for panel total using power×time integration.

        Sums each breaker's power contribution in the direction matching
        this sensor's _panel_energy_key, mirroring the per-breaker sign
        convention in _update_single_breaker_pxt: solar breakers
        (branch_type == "Solar") contribute positive power to Import and
        max(-power, 0) (inverter standby draw) to Consumption; regular
        breakers only ever contribute to Consumption. Using the panel's raw
        totalPower here (as an earlier version did) fed the exact same
        number into both the Import and Consumption sensors, since
        totalPower doesn't distinguish direction.
        """
        current_power = self._panel_total_power()

        now = time.monotonic()
        options = self.coordinator.config_entry.options
        offline = is_panel_offline(self.coordinator, self.panel_id)

        if is_new_day:
            self._counter_reading = None
            self._state = 0.0
            if offline:
                _pause_integration(self)
            else:
                self._last_update_time = now
                self._last_power = current_power
            return True

        if offline:
            _pause_integration(self)
            return

        if self._last_update_time is None or self._state is None:
            service = getattr(self.coordinator, "_service", None)
            added = _catch_up_pxt(
                self,
                current_power,
                lambda span: (
                    service.max_plausible_energy_kwh({"poles": 2}, span)
                    if service is not None else 0.0
                ),
            )
            self._last_update_time = now
            self._last_power = current_power
            if self._state is None:
                self._state = 0.0
            elif added > 0:
                _log_catch_up(self, added)
                self._state += added
            return

        time_span = now - self._last_update_time
        if time_span <= 0:
            return

        self._state = _calc_pxt_energy(
            time_span, self._last_power, current_power,
            self._state or 0.0,
            options, self.entity_id,
            _log_data_warnings_enabled(self.coordinator),
        )
        self._last_update_time = now
        self._last_power = current_power

    def _single_breaker_power(self, new_data: dict) -> float | None:
        """Return the watts that count for this sensor's breaker (see _update_single_breaker_pxt)."""
        try:
            raw_power = float(new_data.get("power", 0))
            if self._is_forced_import:
                # Daily Import sensor: solar generation flows into the panel bus
                # as positive watts.  Ignore the negative (consumption) direction.
                return _import_power(self.coordinator, new_data, raw_power)
            if self._is_solar_breaker or self._energy_key == "import":
                # Daily Consumption sensor on a solar breaker.
                # Inverter standby draw flows FROM the panel (negative watts).
                # Clamp to max(-power, 0) — generation (positive) must not accumulate here.
                return max(-raw_power, 0.0)
            # Regular load breaker — always positive; abs() covers transients.
            return abs(raw_power)
        except (ValueError, TypeError):
            return None

    def _panel_total_power(self) -> float:
        """Return the watts that count for this panel total (see _update_panel_total_pxt)."""
        breakers = self.coordinator.data.get("breakers", {})
        is_import = self._panel_energy_key == "import"
        current_power = 0.0
        for b_data in breakers.values():
            if b_data.get("panel_id") != self.panel_id:
                continue
            if b_data.get("connected") is False:
                # An offline breaker's last power is not a reading.
                continue
            try:
                raw_power = float(b_data.get("power") or 0.0)
            except (ValueError, TypeError):
                continue
            if b_data.get("branch_type") == "Solar":
                if is_import:
                    current_power += max(raw_power, 0.0)
                else:
                    current_power += max(-raw_power, 0.0)
            elif not is_import:
                current_power += abs(raw_power)
            # Regular (non-solar) breakers never contribute to Import.
        return current_power

    def _stamp_counter_reading(self) -> None:
        """Note that the counters just moved the state, and the power then (see _catch_up_pxt)."""
        if self.panel_total:
            _note_counter_reading(self, self._panel_total_power())
        elif new_data := self.coordinator.data.get("breakers", {}).get(self.breaker_data["id"]):
            power = self._single_breaker_power(new_data)
            if power is not None:
                _note_counter_reading(self, power)


class LDATACTDailyUsageSensor(_DailyEnergySensorMixin, LDATACTEntity, SensorEntity, RestoreEntity):
    """Sensor that tracks daily usage from a CT clamp's lifetime total."""

    def __init__(
        self, coordinator: LDATAUpdateCoordinator, data,
        energy_key: str = "consumption",
    ) -> None:
        """Init sensor."""
        self._energy_key: str = energy_key
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        self._state: float | None = None
        self._last_reported: float | None = None  # Monotonic clamp for TOTAL_INCREASING
        # --- Midnight-baseline mode (matches breaker daily sensor) ---
        self._midnight_baseline: float | None = None
        self._last_date: datetime.date | None = None
        self._consecutive_none: int = 0
        # --- Dual mode: hw counters vs power×time fallback ---
        self._use_hw_counters: bool | None = None
        self._last_update_time: float | None = None
        self._last_power: float | None = None
        # (time.monotonic(), watts) when the counters last moved this sensor,
        # for the catch-up when the panel is demoted to power×time.
        self._counter_reading: tuple[float, float] | None = None
        # Manual override: set via ldata.reset_energy_baseline service
        self._accept_next_value: bool = False
        self._consecutive_decrease: int = 0
        # Monotonic-guard timeout: set when a backwards-jump is first detected
        self._monotonic_reject_since: float | None = None

    async def async_added_to_hass(self) -> None:
        """Handle entity which is added to hass to restore state on startup."""
        # Restore saved state BEFORE calling super() for the same reason as
        # LDATADailyUsageSensor — the immediate coordinator listener callback
        # would overwrite _midnight_baseline with the current counter value.
        if last_state := await self.async_get_last_state():
            if last_state.state in (STATE_UNAVAILABLE, STATE_UNKNOWN):
                _LOGGER.warning(
                    "Restore for %s: last recorded state was '%s' — daily total "
                    "could not be restored across this restart and will "
                    "re-baseline from the next reading.",
                    self.entity_id, last_state.state
                )
            else:
                try:
                    restored = _recorded_kwh(last_state)
                    self._state = max(0.0, min(restored, MAX_DAILY_ENERGY_KWH))
                except (ValueError, TypeError):
                    pass

            attrs = last_state.attributes or {}
            try:
                self._midnight_baseline = float(attrs["midnight_baseline"])
            except (KeyError, ValueError, TypeError):
                self._midnight_baseline = None
            if attrs.get("use_hw_counters") is False:
                # Saved while the sensor was on power×time: the baseline is
                # from an earlier counter reading, not from today's start, and
                # would add what the counters passed since (see _state_update).
                # The counter path derives a new one from the restored state.
                self._midnight_baseline = None
            if date_str := attrs.get("last_date"):
                try:
                    self._last_date = datetime.date.fromisoformat(date_str)
                except (ValueError, TypeError):
                    self._last_date = None
            # NOTE: _use_hw_counters is intentionally NOT restored.
            # Mode is re-detected on first update so that firmware changes
            # (e.g. v1 → v2) and code fixes take effect immediately after
            # an HA restart without stale cached mode overriding the detection.
            if "energy_key" in attrs and attrs["energy_key"]:
                self._energy_key = attrs["energy_key"]

        await super().async_added_to_hass()

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        if self._energy_key == "import":
            return "Daily Import"
        return "Daily Consumption"

    @property
    def unique_id_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's unique ID."""
        if self._energy_key == "import":
            return "daily_import"
        return "todaymw"

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return extra attributes for state restoration."""
        attributes = super().extra_state_attributes
        attributes["midnight_baseline"] = self._midnight_baseline
        attributes["last_date"] = self._last_date.isoformat() if self._last_date else None
        attributes["energy_key"] = self._energy_key
        attributes["use_hw_counters"] = self._use_hw_counters
        return attributes

    def _get_ct_consumption(self) -> float | None:
        """Get current lifetime energy counter for this CT, or None if unavailable.

        Returns None for zero values when a non-zero baseline exists -- the API
        sometimes returns 0.0 for stale/missing data rather than a real counter.
        """
        if not self.coordinator.data or "cts" not in self.coordinator.data:
            return None
        ct_data = self.coordinator.data["cts"].get(self.breaker_data["id"])
        if ct_data is None:
            return None
        val = ct_data.get(self._energy_key)
        if val is None:
            return None
        try:
            fval = float(val)
            if fval == 0.0 and self._midnight_baseline and self._midnight_baseline > 1.0:
                return None
            return fval
        except (ValueError, TypeError):
            return None

    def _detect_ct_mode(self) -> bool:
        """Detect whether to use hardware counters or power×time fallback.

        Returns True for hardware counters, False for power×time.

        The authoritative source is the service's _panel_has_hw_counters flag,
        which parse_panels() sets False for all v2+ panels.

        The old fallback of checking consumption > 0 is intentionally removed:
        in v2 firmware energyConsumption is a period counter that resets with
        every bandwidth toggle — it is non-zero between polls even though no
        lifetime hw counters are available, so the check gives a false True.
        """
        if hasattr(self.coordinator, '_service') and self.coordinator._service:
            panel_id = self.breaker_data.get("panel_id")
            if panel_id:
                return self.coordinator._service.panel_has_hw_counters(panel_id)
        # Service unavailable — default to power×time (safe fallback).
        return False

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        if not self.coordinator.data:
            return

        try:
            # Auto-detect mode on first update
            if self._use_hw_counters is None:
                self._use_hw_counters = self._detect_ct_mode()
                if self._use_hw_counters:
                    _LOGGER.debug("CT daily sensor %s: using hardware energy counters", self.entity_id)
                else:
                    _LOGGER.debug("CT daily sensor %s: using power×time fallback", self.entity_id)
            elif self._use_hw_counters and not self._detect_ct_mode():
                # Panel hardware counters no longer trusted — see
                # LDATADailyUsageSensor._state_update.
                self._use_hw_counters = False
                self._consecutive_none = 0
                _LOGGER.debug(
                    "CT daily sensor %s: panel hardware counters no longer trusted "
                    "— switching to power×time fallback", self.entity_id
                )

            if not self._use_hw_counters:
                # See LDATADailyUsageSensor._state_update.
                self._midnight_baseline = None

            today = dt_util.now().date()
            is_new_day = self._last_date is not None and self._last_date != today

            if self._use_hw_counters:
                state = self._state
                self._update_ct_hw(today, is_new_day)
                if self._state != state:
                    self._stamp_counter_reading()
            else:
                self._update_ct_pxt(today, is_new_day)

        except Exception:
            if _log_warnings_enabled(self.coordinator):
                _LOGGER.exception(
                    "Error updating CT daily usage sensor for %s",
                    self.entity_id
                )
            return

        self.async_write_ha_state()

    def _update_ct_hw(self, today: datetime.date, is_new_day: bool):
        """Update daily energy using hardware energy counters (midnight-baseline)."""
        consumption = self._get_ct_consumption()
        if consumption is None:
            self._consecutive_none += 1
            if self._consecutive_none >= HW_COUNTER_NONE_TOLERANCE:
                if _log_data_warnings_enabled(self.coordinator):
                    _LOGGER.warning(
                        "CT consumption unavailable for %s after %d consecutive reads",
                        self.entity_id, self._consecutive_none
                    )
            else:
                if _log_data_warnings_enabled(self.coordinator):
                    _LOGGER.debug(
                        "Transient None for %s (count=%d/%d) -- skipping update",
                        self.entity_id, self._consecutive_none, HW_COUNTER_NONE_TOLERANCE
                    )
            return

        self._consecutive_none = 0

        # --- Midnight reset ---
        if is_new_day:
            if consumption < 1.0:
                # CT energyConsumption is null/0 at midnight — bandwidth toggle
                # hasn't run yet.  Defer baseline to the first real poll value.
                self._midnight_baseline = None
                self._state = 0.0
                self._last_date = today
                return

            self._midnight_baseline = consumption
            self._state = 0.0
            self._last_date = today
            return

        # --- First reading or deferred baseline ---
        if self._midnight_baseline is None:
            
            # Auto-detect energy key if set to "consumption" but import
            # is the active counter (import >> consumption means the
            # consumption counter is stale/frozen on this CT).
            if self._energy_key == "consumption":
                ct_id = self.breaker_data["id"]
                cts = self.coordinator.data.get("cts", {})
                ct = cts.get(ct_id, {})
                imp = float(ct.get("import", 0) or 0)
                cons = float(ct.get("consumption", 0) or 0)
                if imp > cons and imp > 1.0:
                    if _log_data_warnings_enabled(self.coordinator):
                        _LOGGER.info(
                            "CT daily %s: auto-switching to 'import' key "
                            "(import=%.1f >> consumption=%.1f)",
                            self.entity_id, imp, cons
                        )
                    self._energy_key = "import"
                    consumption = self._get_ct_consumption()
                    if consumption is None:
                        return

            if self._state is not None:
                # _state already reflects today's accumulated total (e.g.
                # restored after an HA restart) — derive the baseline from
                # it instead of wiping the daily total back to 0.
                self._midnight_baseline = consumption - self._state
            else:
                self._midnight_baseline = consumption
                self._state = 0.0
            self._last_date = today
            return

        # --- Normal intra-day update ---
        daily = consumption - self._midnight_baseline

        if daily < 0:
            # Negative daily means the consumption reading is stale, partial,
            # or from a reconnect burst.  The midnight baseline is correct —
            # just skip this update and wait for the next good reading.
            # The counter will self-correct when a full update arrives.
            if _log_data_warnings_enabled(self.coordinator):
                _LOGGER.debug(
                    "Skipping negative daily for %s: consumption=%.3f "
                    "< baseline=%.3f (delta=%.3f) -- waiting for correction",
                    self.entity_id, consumption, self._midnight_baseline, daily
                )
            return

        if daily > MAX_DAILY_ENERGY_KWH:
            if _log_data_warnings_enabled(self.coordinator):
                _LOGGER.warning(
                    "Daily energy %.1f kWh for %s exceeds sanity cap "
                    "(%.0f kWh) -- likely corrupted baseline (%.3f). "
                    "Re-baselining.",
                    daily, self.entity_id, MAX_DAILY_ENERGY_KWH,
                    self._midnight_baseline
                )
            self._midnight_baseline = consumption
            daily = 0.0

        daily = self._apply_monotonic_guard(
            daily,
            extra_log_context=f" (consumption={consumption:.3f}, baseline={self._midnight_baseline:.3f})"
        )
        if daily is None:
            return

        self._state = daily
        self._last_date = today

    def _update_ct_pxt(self, today: datetime.date, is_new_day: bool):
        """Update daily energy using power×time integration (v2+ firmware path).

        Uses the CT's combined power (power1 + power2) integrated over time.

        Power direction handling for the GRID CT:

          The CT sits on the main supply lines between the utility meter and
          the panel bus.  The sign convention is:
            positive watts → grid feeding the house (normal consumption)
            negative watts → solar generation exceeds house load; excess
                             flows back through the CT to the grid ("import"
                             from the grid's perspective / solar export)

          • _energy_key == "consumption"  → Daily Consumption sensor.
            Tracks energy drawn FROM the grid: max(power, 0).
            Accumulates whenever the house is buying from the utility.

          • _energy_key == "import"  → Daily Import sensor.
            Tracks solar energy pushed back INTO the grid: max(-power, 0).
            Only accumulates when watts go negative (solar > house load).
            Will be 0 on days without surplus solar.
        """
        if not self.coordinator.data or "cts" not in self.coordinator.data:
            return
        ct_data = self.coordinator.data["cts"].get(self.breaker_data["id"])
        if ct_data is None:
            return

        current_power = self._ct_power(ct_data)
        if current_power is None:
            return

        now = time.monotonic()
        options = self.coordinator.config_entry.options
        offline = is_source_offline(self.coordinator, {**self.breaker_data, **ct_data})

        if is_new_day:
            self._counter_reading = None
            self._state = 0.0
            if offline:
                _pause_integration(self)
            else:
                self._last_update_time = now
                self._last_power = current_power
            self._last_date = today
            return

        if offline:
            _pause_integration(self)
            return

        if self._last_update_time is None or self._state is None:
            # First pxt run after startup or a hw→pxt mode switch.
            # Preserve restored state only when it is explicitly from today.
            # Missing/invalid date metadata cannot prove the value is same-day.
            service = getattr(self.coordinator, "_service", None)
            added = _catch_up_pxt(
                self,
                current_power,
                lambda span: (
                    service.max_plausible_energy_kwh({"poles": 2}, span)
                    if service is not None else 0.0
                ),
            )
            if self._state is None or self._last_date != today:
                self._state = 0.0
                self._last_reported = None
            elif added > 0:
                _log_catch_up(self, added)
                self._state += added
            self._last_update_time = now
            self._last_power = current_power
            self._last_date = today
            return

        time_span = now - self._last_update_time
        if time_span <= 0:
            return

        self._state = _calc_pxt_energy(
            time_span, self._last_power, current_power,
            self._state or 0.0,
            options, self.entity_id,
            _log_data_warnings_enabled(self.coordinator),
        )
        self._last_update_time = now
        self._last_power = current_power
        self._last_date = today

    def _ct_power(self, ct_data: dict) -> float | None:
        """Return the watts that count for this CT's sensor (see _update_ct_pxt)."""
        try:
            raw_power = float(ct_data.get("power", 0))
        except (ValueError, TypeError):
            return None
        if self._energy_key == "import":
            # Solar export: only when CT watts are negative
            return max(-raw_power, 0.0)
        # Grid consumption: only when CT watts are positive
        return max(raw_power, 0.0)

    def _stamp_counter_reading(self) -> None:
        """Note that the counters just moved the state, and the power then (see _catch_up_pxt)."""
        ct_data = (self.coordinator.data or {}).get("cts", {}).get(self.breaker_data["id"])
        if ct_data is not None and (power := self._ct_power(ct_data)) is not None:
            _note_counter_reading(self, power)


class LDATATotalUsageSensor(PanelOnlineMixin, LDATAEntity, SensorEntity):
    """Sensor that reads all outputs from all LDATA devices based on the passed in description."""

    entity_description: SensorDescription

    def __init__(
        self,
        coordinator: LDATAUpdateCoordinator,
        data,
        description: SensorDescription,
        which_leg: str,
    ) -> None:
        """Init sensor."""
        self.entity_description = description
        self.leg_to_total = which_leg
        super().__init__(data=data, coordinator=coordinator)
        self._state = self.total_values()

    def _panel_leg_totals(self) -> dict:
        """Sum the load power/current of this panel's breakers, once per coordinator update.

        Shared by the up-to-5 sibling LDATATotalUsageSensor entities per
        panel (Watts/Amps x leg1/leg2, plus the Amps "both" total) that would
        otherwise each independently scan every breaker on every coordinator
        update. Cached on the coordinator and invalidated whenever
        coordinator.data is replaced with a new object — coordinator.data is
        always swapped wholesale on update, never mutated in place.
        """
        data = self.coordinator.data
        cache = getattr(self.coordinator, "_panel_leg_totals_cache", None)
        if cache is None or cache.get("_data_id") != id(data):
            cache = {"_data_id": id(data)}
            self.coordinator._panel_leg_totals_cache = cache

        panel_serial = self.entity_data["serialNumber"]
        totals = cache.get(panel_serial)
        if totals is not None:
            return totals

        totals = {
            "power1": 0.0, "power2": 0.0,
            "current1": 0.0, "current2": 0.0, "current_both": 0.0,
        }
        if data and "breakers" in data:
            for breaker_data in data["breakers"].values():
                if breaker_data.get("panel_id") != panel_serial:
                    continue

                def _num(key):
                    try:
                        val = breaker_data[key]
                        return float(val) if val is not None else 0.0
                    except (ValueError, KeyError, TypeError):
                        return 0.0

                p1, p2 = _num("power1"), _num("power2")
                c1, c2 = _num("current1"), _num("current2")

                if is_solar(breaker_data):
                    # Feeding the panel is not load. While it draws, each leg
                    # that draws counts.
                    if _num("power") >= 0:
                        continue
                    p1, p2 = -p1, -p2
                    c1 = c1 if p1 > 0 else 0.0
                    c2 = c2 if p2 > 0 else 0.0

                totals["power1"] += max(p1, 0.0)
                totals["power2"] += max(p2, 0.0)
                totals["current1"] += max(c1, 0.0)
                totals["current2"] += max(c2, 0.0)
                # breaker_data["current"] is deliberately de-duplicated for
                # 2-pole breakers (both legs of a 240V circuit carry the same
                # physical current) — but current1/current2 are genuine
                # per-leg bus totals. Sum those here instead so the panel
                # total "Amps" always equals "Amps Leg 1" + "Amps Leg 2",
                # matching how Watts is already additive across both legs.
                totals["current_both"] += max(c1 + c2, 0.0)

        cache[panel_serial] = totals
        return totals

    def total_values(self) -> float:
        """Total value for all breakers."""
        if not self.coordinator.data or "breakers" not in self.coordinator.data:
            return 0.0

        # Fast path: totalPower is pre-calculated and maintained by all update paths.
        # Use it for the common case (total power, both legs) to avoid iterating all breakers.
        if self.entity_description.key == "power" and self.leg_to_total == "both":
            key = self.entity_data["serialNumber"] + "totalPower"
            try:
                return float(self.coordinator.data.get(key, 0))
            except (ValueError, TypeError):
                return 0.0

        totals = self._panel_leg_totals()
        if self.entity_description.key == "current":
            if self.leg_to_total == "both":
                return totals["current_both"]
            return totals.get(f"current{self.leg_to_total}", 0.0)
        return totals.get(f"power{self.leg_to_total}", 0.0)

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        self._state = self.total_values()
        self.async_write_ha_state()

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        if (self.entity_description.name is not None) and (self.leg_to_total != "both"):
            return str(self.entity_description.name) + " Leg " + self.leg_to_total
        return self.entity_description.name

    @property
    def unique_id_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's unique ID."""
        if (self.entity_description.name is not None) and (self.leg_to_total != "both"):
            return (
                "_leg_"
                + self.leg_to_total
                + str(self.entity_description.unique_id_suffix)
            )
        return self.entity_description.unique_id_suffix

    @property
    def native_value(self) -> StateType:
        """Return the power value."""
        if self._state is not None:
            return round(self._state, 2)
        return 0.0


class LDATAOutputSensor(PanelOnlineMixin, LDATAEntity, SensorEntity):
    """Sensor that reads an output based on the passed in description from an LDATA device."""

    entity_description: SensorDescription

    def __init__(
        self, coordinator: LDATAUpdateCoordinator, data, description: SensorDescription
    ) -> None:
        """Init sensor."""
        self.entity_description = description
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        try:
            val = self.breaker_data[self.entity_description.key]
            self._state = float(val) if val is not None else None
        except (ValueError, TypeError):
            self._state = None

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            # Add safety check for coordinator.data
            if breakers := self.coordinator.data.get("breakers"):
                if new_data := breakers.get(self.breaker_data["id"]):
                    self._state = new_data[self.entity_description.key]
                else:
                    self._state = None # Breaker data not found
            else:
                self._state = None # No breaker data in coordinator
        except KeyError:
            self._state = None
        self.async_write_ha_state()

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        return self.entity_description.name

    @property
    def unique_id_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's unique ID."""
        return self.entity_description.unique_id_suffix

    @property
    def native_value(self) -> StateType:
        """Return the power value."""
        if self._state is not None:
            return round(self._state, 2)
        return self._state

    @property
    def extra_state_attributes(self) -> dict[str, str]:
        """Returns the extra attributes for the breaker."""
        attributes = super().extra_state_attributes
        attributes["panel_id"] = self.breaker_data["panel_id"]
        return attributes


class LDATABreakerEnergyUsageSensor(LDATAEntity, SensorEntity, RestoreEntity):
    """Lifetime energy counter for a breaker (Import or Consumption).

    Exposes the hardware energyImport / energyConsumption counters as
    TOTAL_INCREASING sensors so HA's Energy dashboard can track per-breaker
    grid consumption and solar production without any user configuration.

    For solar breakers the Import counter tracks energy flowing back to the
    grid (production) while Consumption tracks energy drawn from the grid.
    """

    _attr_state_class = SensorStateClass.TOTAL_INCREASING
    _attr_device_class = SensorDeviceClass.ENERGY
    _attr_native_unit_of_measurement = UnitOfEnergy.KILO_WATT_HOUR

    entity_description: SensorDescription

    def __init__(
        self, coordinator: LDATAUpdateCoordinator, data, description: SensorDescription
    ) -> None:
        """Init sensor."""
        self.entity_description = description
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        self._state = None
        self._pending_state = None
        # Manual override: set via ldata.reset_energy_baseline service
        self._accept_next_value: bool = False
        self._consecutive_decrease: int = 0
        # When a reading was last accepted or the state last moved
        # (time.time()): power×time, the ledger or a forced value. Restored from the previous
        # run so the plausibility check below also covers the time Home
        # Assistant was down.
        self._last_accepted_ts: float | None = None
        self._implausible_rejections: int = 0
        # Power×time tracking for v2 panels (hw counters unavailable)
        self._last_power: float | None = None
        self._last_update_time: float | None = None  # time.monotonic() of the last update
        # (time.monotonic(), watts) of the last accepted counter reading, for
        # the catch-up when the panel is demoted to power×time. Not restored.
        self._counter_reading: tuple[float, float] | None = None
        # LDATA consumption: the energy-ledger lifetime this state last
        # caught up to. The state only grows by ledger increments, so a
        # restored state (also one from before the ledger existed) never drops.
        self._ledger_ref: float | None = None
        # LDATA consumption, while auto detection has not moved the panel to
        # the ledger: (ledger lifetime, state) when this sensor started
        # waiting. The ledger books every hourly delta from the start, while
        # the counter path reads them as counters and can leave the state
        # frozen. When the sensor starts following the ledger it adds what
        # was booked since then and not counted by the state itself (see
        # _update_hourly), so the hours before the switch are not lost.
        self._ledger_anchor: tuple[float, float] | None = None
        # Set while _state_update runs: the source update asks for a write
        # (_write_state), and _state_update writes once at its end.
        self._defer_writes = False
        self._write_requested = False

    @property
    def available(self) -> bool:
        """Return True if entity is available."""
        return self.coordinator.last_update_success or self._state is not None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return extra attributes, including the energy-ledger reference for restore."""
        attributes = super().extra_state_attributes
        if self._ledger_ref is not None:
            attributes["ledger_ref"] = self._ledger_ref
        if self._ledger_anchor is not None:
            attributes["ledger_mark"], attributes["ledger_mark_state"] = self._ledger_anchor
        return attributes

    async def async_added_to_hass(self) -> None:
        """Handle entity which is added to hass to restore state on startup."""
        # Restore before calling super(), which runs the first update: that
        # update then works from the restored state, ledger reference and
        # anchor instead of from none.
        await self._restore_state()
        await super().async_added_to_hass()

    async def _restore_state(self) -> None:
        """Restore the state, ledger reference and anchor of the previous run."""
        if (last_state := await self.async_get_last_state()) is None:
            return
        try:
            restored = _recorded_kwh(last_state)
        except (ValueError, TypeError):
            # Recorded as unknown: the first update sets the state and the
            # anchor (a stored anchor's state is not this state).
            return
        extra = await self.async_get_last_extra_data()
        extra_data = extra.as_dict() if extra is not None else {}
        # The recorded state is rounded to 0.01 kWh: take the exact state
        # saved with it if it is the same state (a state set by hand in the
        # developer tools is not).
        exact = extra_data.get("state")
        exact_taken = (
            isinstance(exact, (int, float)) and not isinstance(exact, bool)
            and round(exact, 2) == round(restored, 2)
        )
        if exact_taken:
            restored = float(exact)
        self._state = restored
        # When a reading was last accepted or the state last moved, for the
        # plausibility guard. The state's last_updated also moves on writes
        # that do neither (a startup, an anchor), so it is only the fallback
        # for data saved before this version.
        # Saved with the exact state: not the time of a state set by hand.
        accepted = extra_data.get("accepted_ts") if exact_taken else None
        if isinstance(accepted, (int, float)) and not isinstance(accepted, bool):
            self._last_accepted_ts = float(accepted)
        else:
            try:
                self._last_accepted_ts = last_state.last_updated.timestamp()
            except AttributeError:
                pass
        # Without a stored reference (first start with the ledger), the next
        # update continues from the restored state.
        attrs = last_state.attributes or {}
        try:
            self._ledger_ref = float(attrs["ledger_ref"])
        except (KeyError, ValueError, TypeError):
            self._ledger_ref = None
        # Not following the ledger yet: where this sensor started waiting
        # for it (see _ledger_anchor). Whether the panel can still switch is
        # checked in one place, _note_ledger_anchor: the first update, which
        # runs right after this restore, drops a stale anchor before the
        # switch could use it, and the next write stores the drop.
        try:
            anchor = (float(attrs["ledger_mark"]), float(attrs["ledger_mark_state"]))
        except (KeyError, ValueError, TypeError):
            anchor = None
        self._ledger_anchor = anchor if self._ledger_ref is None else None
        # The state follows the ledger by exact increments: restore it
        # unrounded (see _restored_ledger_state). A state saved before this
        # version keeps the recorded value.
        if self._ledger_ref is not None:
            exact = await _restored_ledger_state(self, self._ledger_ref)
            if exact is not None:
                self._state = exact

    @property
    def extra_restore_state_data(self) -> ExtraStoredData | None:
        """Return the unrounded state of a ledger-backed lifetime sensor (see _restored_ledger_state)
        and, for every lifetime sensor, the exact state and when a reading was last accepted or the
        state last moved (see _restore_state)."""
        ledger = _ledger_extra_data(self._state, self._ledger_ref)
        data = ledger.as_dict() if ledger is not None else {}
        if self._state is not None:
            data["state"] = self._state
        if self._last_accepted_ts is not None:
            data["accepted_ts"] = self._last_accepted_ts
        return RestoredExtraData(data) if data else None

    def _hourly_ledger(self):
        """Return the energy ledger if this sensor follows LDATA hourly deltas."""
        if self.entity_description.key != "consumption":
            return None
        return _hourly_energy_ledger(self.coordinator, self.breaker_data.get("panel_id"))

    def ledger_reset(self) -> str | None:
        """Reset a ledger-backed lifetime sensor; return None if not ledger-backed.

        A no-op: the state only grows by ledger increments, and the ledger
        is built from hourly deltas that a panel factory reset does not
        affect, so there is nothing to clear.
        """
        if self._hourly_ledger() is None:
            return None
        return f"lifetime follows the energy ledger, nothing to reset ({self._state} kWh)"

    def _update_hourly(self, ledger) -> None:
        """Follow the LDATA energy ledger (hourly deltas) for the consumption total."""
        total = ledger.lifetime(_ledger_key(self.breaker_data))
        if total is None:
            return  # No energy data for this breaker yet — keep the restored state.
        if self._ledger_ref is None or total < self._ledger_ref:
            # First reading under the ledger (an upgrade keeps its restored,
            # possibly inflated or frozen, value) or a reset ledger: continue
            # from the current state, without a drop in either direction.
            if self._state is None:
                self._state = total
            elif self._ledger_ref is None and self._ledger_anchor is not None:
                # Add what the ledger booked while the panel was undecided,
                # less what the state grew by meanwhile (a counter reading
                # that was accepted, or power×time after the counters were
                # no longer trusted).
                start_total, start_state = self._ledger_anchor
                if total < start_total:
                    # The ledger started over (its store was unreadable, or
                    # the breaker's key changed): it has booked at least
                    # ``total`` since, and nothing is known of the part
                    # before. Credit that only.
                    #
                    # A new ledger that has already booked past the
                    # anchor's total is not noticed: it credits
                    # ``total - start_total``, less than was booked, by
                    # at most ``start_total``. It never credits more: a
                    # new ledger takes no history before its first
                    # delta (``history_floor``), so ``total`` is at most
                    # what it booked since the reset. A store id would
                    # close the gap, but needs restore and migration
                    # rules that cost more than the gap.
                    start_total = 0.0
                credit = (total - start_total) - max(0.0, self._state - start_state)
                if credit > 0:
                    _LOGGER.info(
                        "%s now follows the energy ledger: adding %.3f kWh it booked that "
                        "this sensor had not counted (%s -> %s kWh)",
                        self.entity_id, credit, self._state, self._state + credit,
                    )
                    self._state += credit
        else:
            self._state = (self._state or 0.0) + (total - self._ledger_ref)
        self._ledger_ref = total
        self._ledger_anchor = None
        self._write_state()

    def _note_ledger_anchor(self) -> None:
        """Set or drop the starting point of the catch-up (see _ledger_anchor).

        Set once, at the first update with a state while the panel is
        undecided, and kept however the state moves afterwards. Dropped when
        the panel can no longer be moved to the ledger by detection (Energy
        tracking mode set to lifetime counter, say).
        """
        if self._ledger_ref is not None or self.entity_description.key != "consumption":
            return
        service = getattr(self.coordinator, "_service", None)
        if not self._catch_up_open():
            self._ledger_anchor = None
        elif (
            self._ledger_anchor is None
            and self._state is not None
            and service is not None
            and service.panel_ledger_pending(self.breaker_data.get("panel_id"))
        ):
            total = service.energy_ledger.lifetime(_ledger_key(self.breaker_data))
            self._ledger_anchor = (0.0 if total is None else total, self._state)

    def _catch_up_open(self) -> bool:
        """Return True while this sensor may still switch to the ledger and add what it booked.

        True while the panel is undecided in Auto mode, or already on the
        ledger (Hourly deltas, set or detected). The caller also checks that
        the sensor does not follow the ledger yet (no _ledger_ref).
        """
        service = getattr(self.coordinator, "_service", None)
        if service is not None and service.panel_ledger_pending(self.breaker_data.get("panel_id")):
            return True
        return self._hourly_ledger() is not None

    def _use_pxt_mode(self) -> bool:
        """Return True if this panel has no hw counters and we should integrate power×time."""
        if hasattr(self.coordinator, '_service') and self.coordinator._service:
            panel_id = self.breaker_data.get("panel_id")
            if panel_id:
                return not self.coordinator._service.panel_has_hw_counters(panel_id)
        return False  # default: hw counter path (safe for v1)

    def _source_offline(self, new_data: dict) -> bool:
        """Return True while the breaker or its panel is reported offline.

        The coordinator keeps re-publishing the last data it has while a hub
        is down. To the guards below such a repeat looks like a fresh reading,
        which would restart the plausibility clock every update: after a long
        outage the first real reading would then be judged against only a
        minute of elapsed time and rejected as implausible. An offline source
        sends no readings, so they are skipped and the clock keeps measuring
        from the last reading that actually came from the hub. Power×time
        integration pauses the same way (see _pause_integration).

        Only an explicit ``connected: False`` counts; a missing flag means
        online.
        """
        return is_source_offline(self.coordinator, {**self.breaker_data, **new_data})

    def _is_implausible_increase(self, new_value: float, new_data: dict) -> bool:
        """Return True if the counter rose more than this breaker could have drawn.

        Measured from the last accepted reading or move of the state (power×time,
        the ledger, a forced value), kept across restarts. A hub whose counter is not a real lifetime counter can
        report a lifetime-sized value that then stays stable across polls,
        which the pending-confirmation check in _check_spike_and_update would
        accept. No amount of repetition makes a rise the breaker cannot carry
        real, so this runs first. Unknown elapsed time means no check.
        """
        if self._state is None or self._last_accepted_ts is None:
            return False
        increase = new_value - float(self._state)
        if increase <= 0:
            return False
        service = getattr(self.coordinator, "_service", None)
        if service is None:
            return False
        elapsed = time.time() - self._last_accepted_ts
        limit = service.max_plausible_energy_kwh({**self.breaker_data, **new_data}, elapsed)
        return increase > limit

    def _stamp_counter_reading(self, new_data) -> None:
        """Note an accepted counter reading and the power with it (see _catch_up_pxt)."""
        power = self._pxt_power(new_data)
        if power is not None:
            _note_counter_reading(self, power)

    def _pxt_power(self, new_data) -> float | None:
        """Return the watts that count for this sensor (see _update_pxt), or None if unreadable."""
        try:
            raw_power = float(new_data.get("power", 0) or 0)
        except (ValueError, TypeError):
            return None
        if self.entity_description.key == "import":
            return _import_power(self.coordinator, new_data, raw_power)
        return abs(raw_power)

    def _update_pxt(self, new_data) -> None:
        """Accumulate lifetime energy from instantaneous power (used on v2 panels).

        Called instead of the hardware-counter path when the panel firmware
        reports period counters instead of monotonically-increasing lifetime
        counters (firmware ≥ 2.x).

        Direction conventions
        ─────────────────────
        Import sensor  (key="import"):
            Solar breaker — positive watts = solar generation flowing INTO the
            panel bus.  Clamp to max(power, 0) to ignore inverter standby draw.

        Consumption sensor  (key="consumption"):
            Load breaker  — power is virtually always positive (consuming from
            the panel bus).  abs() absorbs rare firmware transients.
        """
        if self._source_offline(new_data):
            _pause_integration(self)
            return

        current_power = self._pxt_power(new_data)
        if current_power is None:
            return

        now = time.monotonic()
        options = self.coordinator.config_entry.options

        if self._last_update_time is None:
            # First update after startup or a demotion: no clock yet. After a
            # demotion, the time since the last accepted counter reading is
            # made up once; at startup there is no such reading.
            service = getattr(self.coordinator, "_service", None)
            added = _catch_up_pxt(
                self,
                current_power,
                lambda span: (
                    service.max_plausible_energy_kwh({**self.breaker_data, **new_data}, span)
                    if service is not None else 0.0
                ),
            )
            self._last_update_time = now
            self._last_power = current_power
            if self._state is None:
                self._state = 0.0
                self._write_state()
            elif added > 0:
                _LOGGER.info(
                    "%s: panel switched to power×time, adding %.3f kWh for the time "
                    "since its last accepted counter reading", self.entity_id, added,
                )
                self._state += added
                self._write_state()
            return

        time_span = now - self._last_update_time
        if time_span <= 0:
            return

        self._state = _calc_pxt_energy(
            time_span, self._last_power, current_power,
            self._state or 0.0,
            options, self.entity_id,
            _log_data_warnings_enabled(self.coordinator),
        )
        self._last_update_time = now
        self._last_power = current_power
        self._write_state()

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        # One write per update, after the anchor is noted: the source update
        # writes before the anchor is set or dropped, or not at all while the
        # counter path is frozen, and the anchor must reach the restore data
        # either way. An exception still writes what the update changed
        # before it, and is raised as it was.
        before = (self._state, self._ledger_ref, self._ledger_anchor)
        self._defer_writes = True
        self._write_requested = False
        try:
            self._update_from_source()
            self._note_ledger_anchor()
        except Exception:
            try:
                self._end_update(*before)
            except Exception:  # noqa: BLE001 - the update's own error is the one to raise
                _LOGGER.exception("%s: writing the state after a failed update failed", self.entity_id)
            raise
        self._end_update(*before)

    def _end_update(
        self, state: float | None, ledger_ref: float | None, anchor: tuple[float, float] | None
    ) -> None:
        """Note when the state moved and do the update's one write (see _state_update)."""
        self._defer_writes = False
        if self._state != state and self._state is not None:
            # Power×time and the ledger move it too (the counter path stamps
            # every reading it accepts); the plausibility guard measures from
            # here (see _is_implausible_increase).
            self._last_accepted_ts = time.time()
        # The reference and the anchor go into the restore data: a change to
        # either is written, also when the state did not move.
        write = (
            self._write_requested
            or self._state != state
            or self._ledger_ref != ledger_ref
            or (self._ledger_ref is None and self._ledger_anchor != anchor)
        )
        self._write_requested = False
        if write:
            self.async_write_ha_state()

    def _write_state(self) -> None:
        """Write the state, or have _state_update write it once at its end."""
        if self._defer_writes:
            self._write_requested = True
        else:
            self.async_write_ha_state()

    def _update_from_source(self) -> None:
        """Update from the ledger, the lifetime counter or power×time."""
        try:
            if breakers := self.coordinator.data.get("breakers"):
                if new_data := breakers.get(self.breaker_data["id"]):
                    # LDATA consumption comes from the hourly-delta ledger.
                    if (ledger := self._hourly_ledger()) is not None:
                        self._counter_reading = None
                        self._update_hourly(ledger)
                        return
                    # Not following the ledger (any more): the next time it
                    # does, it continues from the state of that moment.
                    self._ledger_ref = None

                    # On v2 panels the hw counters are period counters — integrate
                    # power×time to build a monotonically-increasing lifetime total.
                    if self._use_pxt_mode():
                        self._update_pxt(new_data)
                        return

                    # ── v1 hardware counter path ──────────────────────────────
                    # An offline hub re-publishes stale data, not readings.
                    if self._source_offline(new_data):
                        return

                    raw = new_data.get(self.entity_description.key)
                    if raw is None:
                        return  # Field missing — keep last state
                    new_value = float(raw)
                    ROUNDING_TOLERANCE = 0.05

                    # Reject near-zero values when state is well above zero —
                    # bandwidth toggle / reconnect bursts return energyConsumption=0
                    # (or a transient near-zero like 0.04) for breakers that
                    # haven't responded yet.  A genuine counter can't drop from
                    # >1 kWh to <1 kWh in a single poll cycle.
                    if new_value < 1.0 and self._state is not None and self._state > 1.0:
                        return

                    # First update — accept unconditionally
                    if self._state is None:
                        self._state = new_value
                        self._last_accepted_ts = time.time()
                        self._stamp_counter_reading(new_data)
                        self._write_state()
                        return

                    # Manual override: accept unconditionally after service call
                    if self._accept_next_value:
                        _LOGGER.info(
                            "Accepting reset value for %s: %s (was %s)",
                            self.entity_id, new_value, self._state
                        )
                        self._state = new_value
                        self._last_accepted_ts = time.time()
                        self._stamp_counter_reading(new_data)
                        self._accept_next_value = False
                        self._consecutive_decrease = 0
                        self._implausible_rejections = 0
                        # A spike held before the reset is not confirmed against.
                        self._pending_state = None
                        self._write_state()
                        return

                    # Decrease guard — TOTAL_INCREASING must never go backward
                    if (float(self._state) - new_value) > ROUNDING_TOLERANCE:
                        self._consecutive_decrease += 1
                        # A reading of at least a kWh that is still below the
                        # accepted lifetime total is evidence the hub's counter
                        # is not a lifetime counter (near-zero readings are
                        # bandwidth-toggle transients and prove nothing).
                        service = getattr(self.coordinator, "_service", None)
                        if service is not None and new_value >= HW_COUNTER_TRANSIENT_KWH:
                            service.report_hw_counter_untrusted(
                                self.breaker_data.get("panel_id"),
                                f"{self.entity_id} read {new_value} against an accepted {self._state}",
                            )
                        if _log_data_warnings_enabled(self.coordinator):
                            log_fn = _LOGGER.warning if self._consecutive_decrease <= 1 else _LOGGER.debug
                            log_fn(
                                "Ignoring decreasing value for %s: new=%s, old=%s "
                                "(use ldata.reset_energy_baseline service to override)",
                                self.entity_id, new_value, self._state
                            )
                        return

                    # Hold minor decreases within tolerance
                    if new_value < float(self._state):
                        new_value = float(self._state)

                    # Plausibility guard — a rise the breaker could not have
                    # drawn is rejected however stable it is across polls
                    # (the spike check below would accept it on the second
                    # identical reading).
                    if self._is_implausible_increase(new_value, new_data):
                        self._implausible_rejections += 1
                        if _log_data_warnings_enabled(self.coordinator):
                            log_fn = _LOGGER.warning if self._implausible_rejections <= 1 else _LOGGER.debug
                            log_fn(
                                "Ignoring implausible increase for %s: new=%s, old=%s — more than "
                                "this breaker could have drawn since the last accepted reading or change "
                                "(use ldata.reset_energy_baseline service to accept it)",
                                self.entity_id, new_value, self._state
                            )
                        return

                    # Spike detection using shared helper
                    new_state, self._pending_state, accepted = _check_spike_and_update(
                        self._state, self._pending_state, new_value,
                        self.entity_id, _log_data_warnings_enabled(self.coordinator),
                    )
                    if accepted:
                        self._state = new_state
                        self._last_accepted_ts = time.time()
                        self._stamp_counter_reading(new_data)
                        self._implausible_rejections = 0
                else:
                    if _log_warnings_enabled(self.coordinator):
                        _LOGGER.debug("Breaker %s not found in update.", self.breaker_data["id"])
            else:
                if _log_warnings_enabled(self.coordinator):
                    _LOGGER.debug("No 'breakers' data found in coordinator update.")

        except (KeyError, ValueError, TypeError, ZeroDivisionError):
            if _log_warnings_enabled(self.coordinator):
                _LOGGER.debug("Invalid value received for %s", self.entity_id)
            return

        self._write_state()

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        return self.entity_description.name

    @property
    def unique_id_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's unique ID."""
        return self.entity_description.unique_id_suffix

    @property
    def native_value(self) -> StateType:
        """Return the energy value."""
        if self._state is not None:
            return round(self._state, 2)
        return self._state


class LDATAPanelOutputSensor(PanelOnlineMixin, LDATAEntity, SensorEntity):
    """Sensor that reads an output based on the passed in description from an LDATA device."""

    entity_description: SensorDescription

    def __init__(
        self,
        coordinator: LDATAUpdateCoordinator,
        data,
        description: SensorDescription,
        which_leg: str,
    ) -> None:
        """Init sensor."""
        self.entity_description = description
        self.leg_to_total = which_leg
        super().__init__(data=data, coordinator=coordinator)
        self.panel_data = data
        value = self.panel_data["data"][self.entity_description.key + self.leg_to_total]
        try:
            # None (e.g. no rmsVoltage in the panel listing at setup) is unknown.
            self._state = float(value) if value is not None else None
        except (TypeError, ValueError):
            self._state = 0.0

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            if self.coordinator.data.get("panels"):
                panel = find_panel(self.coordinator, self.panel_data["id"])
                if panel is not None:
                    self._state = panel[self.entity_description.key + self.leg_to_total]
                # else: no matching panel this cycle — leave prior state as-is
            else:
                self._state = None  # No panel data in coordinator
        except KeyError:
            self._state = None
        self.async_write_ha_state()

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        return str(self.entity_description.name) + " Leg " + self.leg_to_total

    @property
    def unique_id_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's unique ID."""
        return (
            "_leg_" + self.leg_to_total + str(self.entity_description.unique_id_suffix)
        )

    @property
    def native_value(self) -> StateType:
        """Return the power value."""
        if self._state is not None:
            return round(self._state, 2)
        return self._state


class LDATACTOutputSensor(PanelOnlineMixin, LDATACTEntity, SensorEntity):
    """Sensor that reads an output based on the passed in description from an LDATA device."""

    entity_description: SensorDescription

    def __init__(
        self, coordinator: LDATAUpdateCoordinator, data, description: SensorDescription
    ) -> None:
        """Init sensor."""
        self.entity_description = description
        super().__init__(data=data, coordinator=coordinator)
        self.ct_data = data
        self._pending_state = None
        try:
            self._state = float(self.ct_data[self.entity_description.key])
        except ValueError:
            self._state = 0.0

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            # Add safety check for coordinator.data
            if cts := self.coordinator.data.get("cts"):
                if new_data := cts.get(self.ct_data["id"]):
                    new_value = float(new_data[self.entity_description.key])
                    log_enabled = _log_data_warnings_enabled(self.coordinator)

                    # Hard reject: no confirmation path, no pending state — this is
                    # never a real reading for a residential/light-commercial CT.
                    if abs(new_value) > _CT_POWER_HARD_MAX_W:
                        _LOGGER.error(
                            "Discarding impossible value for %s: %s (exceeds hard "
                            "ceiling of %s W) — not entering spike-confirmation, "
                            "this is never a real CT reading",
                            self.entity_id, new_value, _CT_POWER_HARD_MAX_W
                        )
                        self._pending_state = None
                    else:
                        # Spike detection: only flag readings that exceed the residential
                        # service ceiling (_CT_POWER_MAX_W).  The previous zero-to-high
                        # and ratio-based checks caused false positives on the grid CT,
                        # which legitimately swings from near-zero (solar covering load)
                        # to 5–8 kW when a large appliance starts.
                        is_potential_spike = abs(new_value) > _CT_POWER_MAX_W

                        if is_potential_spike:
                            if self._pending_state is not None:
                                if self._pending_state != 0 and abs(new_value - self._pending_state) / abs(self._pending_state) < 0.15:
                                    if log_enabled:
                                        _LOGGER.info("Accepting consistent high value for %s: %s", self.entity_id, new_value)
                                    self._state = new_value
                                    self._pending_state = None
                                else:
                                    if log_enabled:
                                        _LOGGER.warning("Discarding inconsistent spike for %s: new=%s, pending=%s", self.entity_id, new_value, self._pending_state)
                                    self._pending_state = new_value
                            else:
                                if log_enabled:
                                    _LOGGER.warning("High value detected for %s. Pending verification: %s", self.entity_id, new_value)
                                self._pending_state = new_value
                        else:
                            self._pending_state = None
                            self._state = new_value
                else:
                    self._state = None # CT data not found
            else:
                self._state = None # No CT data in coordinator

        except (KeyError, ValueError, TypeError, ZeroDivisionError):
            # If any error occurs during parsing, set state to unavailable.
            self._state = None
            self._pending_state = None
        self.async_write_ha_state()

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        return self.entity_description.name

    @property
    def unique_id_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's unique ID."""
        return self.entity_description.unique_id_suffix

    @property
    def native_value(self) -> StateType:
        """Return the power value."""
        if self._state is not None:
            return round(self._state, 2)
        return self._state


class LDATAEnergyUsageSensor(LDATACTEntity, SensorEntity, RestoreEntity):
    """Sensor that reads an output based on the passed in description from an LDATA CT device."""

    _attr_state_class = SensorStateClass.TOTAL_INCREASING
    _attr_device_class = SensorDeviceClass.ENERGY
    _attr_native_unit_of_measurement = UnitOfEnergy.KILO_WATT_HOUR

    entity_description: SensorDescription

    def __init__(
        self, coordinator: LDATAUpdateCoordinator, data, description: SensorDescription
    ) -> None:
        """Init sensor."""
        self.entity_description = description
        super().__init__(data=data, coordinator=coordinator)
        self.ct_data = data
        self._state = None # Initialize state as None to be populated by restore or first update.
        self._pending_state = None
        # Track consecutive decreases — if the API consistently reports a
        # lower value than the restored state, the restored state was
        # corrupted and we should accept the real value.
        self._consecutive_decrease: int = 0
        # Manual override: set via ldata.reset_energy_baseline service
        self._accept_next_value: bool = False
        # Power×time tracking for v2 panels (hw counters unavailable)
        self._last_power: float | None = None
        self._last_update_time: float | None = None  # time.monotonic() of the last update
        # (time.monotonic(), watts) of the last accepted counter reading, for
        # the catch-up when the panel is demoted to power×time. Not restored.
        self._counter_reading: tuple[float, float] | None = None

    @property
    def available(self) -> bool:
        """Return True if entity is available."""
        # The entity is available if the coordinator has data OR if the sensor has a valid state (from restore).
        return self.coordinator.last_update_success or self._state is not None

    async def async_added_to_hass(self) -> None:
        """Handle entity which is added to hass to restore state on startup."""
        # Restore the last known state from the database before super() runs
        # the first update, as the daily sensors do, so that update compares
        # against the restored total.
        if last_state := await self.async_get_last_state():
            try:
                self._state = _recorded_kwh(last_state)
            except (ValueError, TypeError):
                pass # Ignore if the stored state is invalid
        await super().async_added_to_hass()

    def _use_pxt_mode(self) -> bool:
        """Return True if this CT's panel has no hw counters — use power×time integration."""
        if hasattr(self.coordinator, '_service') and self.coordinator._service:
            panel_id = self.ct_data.get("panel_id")
            if panel_id:
                return not self.coordinator._service.panel_has_hw_counters(panel_id)
        return False  # default: hw counter path (safe for v1)

    def _source_offline(self, new_data: dict) -> bool:
        """Return True while the CT's panel is reported offline.

        An offline panel sends no readings: its CTs' last power is only
        re-published, so it is not integrated (see _pause_integration).
        """
        return is_source_offline(self.coordinator, {**self.ct_data, **new_data})

    def _pxt_power(self, new_data) -> float | None:
        """Return the watts that count for this sensor (see _update_pxt), or None if unreadable."""
        try:
            raw_power = float(new_data.get("power", 0) or 0)
        except (ValueError, TypeError):
            return None
        if self.entity_description.key == "import":
            # Solar return: CT negative = house → grid
            return max(-raw_power, 0.0)
        # Grid consumption: CT positive = grid → house
        return max(raw_power, 0.0)

    def _stamp_counter_reading(self, new_data) -> None:
        """Note an accepted counter reading and the power with it (see _catch_up_pxt)."""
        power = self._pxt_power(new_data)
        if power is not None:
            _note_counter_reading(self, power)

    def _update_pxt(self, new_data) -> None:
        """Accumulate lifetime energy from instantaneous CT power (used on v2 panels).

        Called instead of the hardware-counter path when the panel firmware
        reports period counters instead of monotonically-increasing lifetime
        counters (firmware ≥ 2.x).

        Direction conventions (Grid CT sign convention)
        ────────────────────────────────────────────────
        Consumption sensor  (key="consumption"):
            Positive CT watts = power flowing grid → house.
            Clamp to max(power, 0) — ignore negative (solar return) direction.

        Import / return sensor  (key="import"):
            Negative CT watts = solar excess flowing house → grid.
            Clamp to max(-power, 0) — only accumulate when CT is negative.
        """
        if self._source_offline(new_data):
            _pause_integration(self)
            return

        current_power = self._pxt_power(new_data)
        if current_power is None:
            return

        now = time.monotonic()
        options = self.coordinator.config_entry.options

        if self._last_update_time is None:
            # First update after startup or a demotion: no clock yet. After a
            # demotion, the time since the last accepted counter reading is
            # made up once; at startup there is no such reading.
            service = getattr(self.coordinator, "_service", None)
            added = _catch_up_pxt(
                self,
                current_power,
                lambda span: (
                    service.max_plausible_energy_kwh({"poles": 2}, span)
                    if service is not None else 0.0
                ),
            )
            self._last_update_time = now
            self._last_power = current_power
            if self._state is None:
                self._state = 0.0
                self.async_write_ha_state()
            elif added > 0:
                _LOGGER.info(
                    "%s: panel switched to power×time, adding %.3f kWh for the time "
                    "since its last accepted counter reading", self.entity_id, added,
                )
                self._state += added
                self.async_write_ha_state()
            return

        time_span = now - self._last_update_time
        if time_span <= 0:
            return

        self._state = _calc_pxt_energy(
            time_span, self._last_power, current_power,
            self._state or 0.0,
            options, self.entity_id,
            _log_data_warnings_enabled(self.coordinator),
        )
        self._last_update_time = now
        self._last_power = current_power
        self.async_write_ha_state()

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            # Add safety check for coordinator.data
            if cts := self.coordinator.data.get("cts"):
                if new_data := cts.get(self.ct_data["id"]):
                    # On v2 panels the hw counters are period counters — integrate
                    # power×time to build a monotonically-increasing lifetime total.
                    if self._use_pxt_mode():
                        self._update_pxt(new_data)
                        return

                    # ── v1 hardware counter path ──────────────────────────────
                    new_value = float(new_data[self.entity_description.key])
                    ROUNDING_TOLERANCE = 0.05

                    # Reject near-zero values when state is well above zero —
                    # bandwidth toggle / reconnect bursts return 0 (or a
                    # transient near-zero) for CTs that haven't responded yet.
                    # A genuine counter can't drop from >1 kWh to <1 kWh in
                    # a single poll cycle.
                    if new_value < 1.0 and self._state is not None and self._state > 1.0:
                        return

                    # Initialize state on the very first update if not already set by restore.
                    if self._state is None:
                        self._state = new_value
                        self._stamp_counter_reading(new_data)
                        self.async_write_ha_state()
                        return

                    # --- Data Validation ---
                    # Manual override: accept unconditionally after service call
                    if self._accept_next_value:
                        _LOGGER.info(
                            "Accepting reset value for %s: %s (was %s)",
                            self.entity_id, new_value, self._state
                        )
                        self._state = new_value
                        self._stamp_counter_reading(new_data)
                        self._accept_next_value = False
                        self._consecutive_decrease = 0
                        self.async_write_ha_state()
                        return

                    # Check for a significant decrease, ignoring minor rounding/jitter.
                    if (float(self._state) - new_value) > ROUNDING_TOLERANCE:
                        # Never accept a decrease to near-zero — this is a
                        # reconnect burst, not a genuine counter correction.
                        # A real corrupted restore would show a plausible
                        # counter value (>10% of old), not 0.0 or near-zero.
                        if self._state > 10.0 and new_value < self._state * 0.1:
                            if _log_data_warnings_enabled(self.coordinator):
                                _LOGGER.debug(
                                    "Ignoring near-zero value for %s: new=%s, old=%s "
                                    "(likely reconnect burst)",
                                    self.entity_id, new_value, self._state
                                )
                            return # Exit without updating or counting.

                        self._consecutive_decrease += 1
                        if _log_data_warnings_enabled(self.coordinator):
                            log_fn = _LOGGER.warning if self._consecutive_decrease <= 1 else _LOGGER.debug
                            log_fn(
                                "Ignoring decreasing value for %s: new=%s, old=%s "
                                "(use ldata.reset_energy_baseline service to override)",
                                self.entity_id, new_value, self._state
                            )
                        return # Exit without updating.

                    self._consecutive_decrease = 0

                    # For minor decreases within tolerance, hold the previous value
                    # to maintain TOTAL_INCREASING contract with HA.
                    if new_value < float(self._state):
                        new_value = float(self._state)

                    # Spike detection using shared helper
                    new_state, self._pending_state, accepted = _check_spike_and_update(
                        self._state, self._pending_state, new_value,
                        self.entity_id, _log_data_warnings_enabled(self.coordinator),
                    )
                    if accepted:
                        self._state = new_state
                        self._stamp_counter_reading(new_data)
                else:
                    # CT data not found, do not change state
                    if _log_warnings_enabled(self.coordinator):
                        _LOGGER.debug("Data for CT %s not found in update.", self.ct_data["id"])
            else:
                # No CT data in coordinator, do not change state
                if _log_warnings_enabled(self.coordinator):
                    _LOGGER.debug("No 'cts' data found in coordinator update.")

        except (KeyError, ValueError, TypeError, ZeroDivisionError):
            if _log_warnings_enabled(self.coordinator):
                _LOGGER.debug("Invalid value received for %s", self.entity_id)
            return

        self.async_write_ha_state()

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        return self.entity_description.name

    @property
    def unique_id_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's unique ID."""
        return self.entity_description.unique_id_suffix

    @property
    def native_value(self) -> StateType:
        """Return the power value."""
        if self._state is not None:
            return round(self._state, 2)
        return self._state


# ── Breaker diagnostic sensors ───────────────────────────────────────


class LDATABreakerStateSensor(PanelOnlineMixin, LDATAEntity, SensorEntity):
    """Expose raw breaker state and trip context."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, data) -> None:
        """Initialize the raw breaker state sensor."""
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        self._diagnostic_data = data

    @callback
    def _handle_coordinator_update(self) -> None:
        """Refresh raw state without collapsing trip details to on/off."""
        try:
            breakers = self.coordinator.data.get("breakers", {})
            self._diagnostic_data = breakers.get(self.breaker_data["id"], {})
        except (AttributeError, KeyError, TypeError):
            self._diagnostic_data = {}
        self.async_write_ha_state()

    @property
    def native_value(self) -> StateType:
        """Return Leviton's raw state so new trip states remain visible."""
        return self._diagnostic_data.get("state")

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return an allowlist of non-sensitive trip diagnostics."""
        data = self._diagnostic_data
        return {
            "second_pole_state": data.get("state2"),
            "previous_state": data.get("previous_state"),
            "previous_second_pole_state": data.get("previous_state2"),
            "change_reason": data.get("change_reason"),
            "remote_state": data.get("remoteState"),
            "meter_chip_ok": data.get("meter_chip_ok"),
            "locked": data.get("locked"),
            "branch_type": data.get("branch_type"),
            "critical": data.get("critical"),
            "critical_second_pole": data.get("critical2"),
        }

    @property
    def name_suffix(self) -> str | None:
        """Return the entity name suffix."""
        return "Breaker State"

    @property
    def unique_id_suffix(self) -> str | None:
        """Return the stable unique ID suffix."""
        return "breaker_state"


class LDATABreakerOperationalStateSensor(PanelOnlineMixin, LDATAEntity, SensorEntity):
    """Breaker operational state diagnostic sensor.

    Reports the operationalState field from the Leviton API.
    Normally "Normal"; other values indicate a fault condition. The second
    pole of a 2-pole breaker reports its own (operationalState2), kept in the
    second_pole_state attribute. A fault on the second pole alone is the
    breaker's state too, as Leviton's app shows it.
    """

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, data) -> None:
        """Init sensor."""
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        self._state = data.get("operationalState", "Normal")
        self._second = data.get("operationalState2") or None

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            if breakers := self.coordinator.data.get("breakers"):
                if new_data := breakers.get(self.breaker_data["id"]):
                    self._state = new_data.get("operationalState", "Normal")
                    self._second = new_data.get("operationalState2") or None
        except (KeyError, TypeError):
            pass
        self.async_write_ha_state()

    @staticmethod
    def _fine(state: Any) -> bool:
        """Return whether a pole's operational state is no fault.

        Leviton reports UNDEFINED for a pole that has nothing to say.
        """
        return not state or str(state).casefold() in ("normal", "undefined")

    @property
    def native_value(self) -> StateType:
        """Return the first pole's state, or the second's when only it is faulted."""
        if self._fine(self._state) and not self._fine(self._second):
            return self._second
        return self._state

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return the breaker's leg and its second pole's operational state.

        The second pole's state is None on a 1-pole breaker.
        """
        return {**super().extra_state_attributes, "second_pole_state": self._second}

    @property
    def name_suffix(self) -> str | None:
        return "Operational State"

    @property
    def unique_id_suffix(self) -> str | None:
        return "operational_state"

    @property
    def icon(self) -> str:
        if not (self._fine(self._state) and self._fine(self._second)):
            return "mdi:alert-circle"
        return "mdi:check-circle-outline"


class LDATABreakerBleRSSISensor(PanelOnlineMixin, LDATAEntity, SensorEntity):
    """Breaker BLE signal strength diagnostic sensor.

    Reports the bleRSSI field — the Bluetooth Low Energy signal strength
    between the breaker and the panel hub. Lower (more negative) values
    indicate weaker signal. Useful for diagnosing communication issues.
    """

    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_native_unit_of_measurement = "dBm"
    _attr_device_class = SensorDeviceClass.SIGNAL_STRENGTH

    def __init__(self, coordinator, data) -> None:
        """Init sensor."""
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        self._state = data.get("bleRSSI")

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            if breakers := self.coordinator.data.get("breakers"):
                if new_data := breakers.get(self.breaker_data["id"]):
                    val = new_data.get("bleRSSI")
                    if val is not None and val < 0:
                        if self._state is None or abs(val - self._state) > 5:
                            self._state = val
        except (KeyError, TypeError):
            pass
        self.async_write_ha_state()

    @property
    def native_value(self) -> StateType:
        if self._state is not None:
            return round(self._state, 0)
        return self._state

    @property
    def name_suffix(self) -> str | None:
        return "BLE Signal"

    @property
    def unique_id_suffix(self) -> str | None:
        return "ble_rssi"


class LDATABreakerPositionSensor(LDATAEntity, SensorEntity):
    """Breaker panel slot position diagnostic sensor.

    The Status binary sensor already carries `position` as an extra
    attribute, but attributes aren't visible on a device's page without
    opening that entity's own dialog — this surfaces it as its own row
    on the breaker's device page instead.
    """

    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_icon = "mdi:numeric"

    def __init__(self, coordinator, data) -> None:
        """Init sensor."""
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        self._state = data.get("position")

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            if breakers := self.coordinator.data.get("breakers"):
                if new_data := breakers.get(self.breaker_data["id"]):
                    self._state = new_data.get("position")
        except (KeyError, TypeError):
            pass
        self.async_write_ha_state()

    @property
    def native_value(self) -> StateType:
        return self._state

    @property
    def name_suffix(self) -> str | None:
        return "Position"

    @property
    def unique_id_suffix(self) -> str | None:
        return "position"


# ── Panel diagnostic sensors ────────────────────────────────────────


class LDATAPanelWifiRSSISensor(PanelOnlineMixin, LDATAEntity, SensorEntity):
    """Panel WiFi signal strength diagnostic sensor.

    Reports the rssi field from the IotWhem device — the WiFi signal
    strength of the panel's connection to the router. Lower (more negative)
    values indicate weaker signal. Updated via WebSocket in real-time.
    """

    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_native_unit_of_measurement = "dBm"
    _attr_device_class = SensorDeviceClass.SIGNAL_STRENGTH

    def __init__(self, coordinator, data) -> None:
        """Init sensor."""
        super().__init__(data=data, coordinator=coordinator)
        self.panel_data = data
        self._panel_id = data["data"]["id"]
        self._state = data["data"].get("rssi")

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            panel = find_panel(self.coordinator, self._panel_id)
            if panel is not None:
                # Follow the coordinator's current value, including None, so a
                # hub that moves from Wi-Fi to Ethernet stops showing its last
                # Wi-Fi reading. WHEMS WebSocket updates only overwrite rssi
                # when present.
                self._state = panel.get("rssi")
        except (KeyError, TypeError):
            pass
        self.async_write_ha_state()

    @property
    def native_value(self) -> StateType:
        if self._state is not None:
            return round(self._state, 0)
        return self._state

    @property
    def name_suffix(self) -> str | None:
        return "WiFi Signal"

    @property
    def unique_id_suffix(self) -> str | None:
        return "wifi_rssi"

    @property
    def icon(self) -> str:
        if self._state is not None:
            if self._state >= -50:
                return "mdi:wifi-strength-4"
            elif self._state >= -60:
                return "mdi:wifi-strength-3"
            elif self._state >= -70:
                return "mdi:wifi-strength-2"
            elif self._state >= -80:
                return "mdi:wifi-strength-1"
            else:
                return "mdi:wifi-strength-alert-outline"


class DecoraSignalSensor(DecoraEntity, SensorEntity):
    """Signal strength sensor for a Decora Smart Wi-Fi device."""

    _attr_device_class = SensorDeviceClass.SIGNAL_STRENGTH
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "dBm"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, data) -> None:
        """Init DecoraSignalSensor."""
        super().__init__(data=data, coordinator=coordinator)
        self._state = data.get("rssi")

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        device = self._get_device_data()
        if device:
            self._state = device.get("rssi")
        self.async_write_ha_state()

    @property
    def native_value(self) -> StateType:
        """Return the signal strength value."""
        return self._state

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the device's name."""
        return "Signal Strength"

    @property
    def unique_id_suffix(self) -> str | None:
        """Return the unique id suffix."""
        return "rssi"

    @property
    def icon(self) -> str:
        """Return the icon."""
        return "mdi:wifi"


GFCI_STATUS_MAP = {
    "": "Protected",
    "GFCI_FAULT": "Fault",
    "MANUAL_TRIP": "Test",
}

GFCI_STATUS_OPTIONS = ["Fault", "Protected", "Test", "Unknown"]


class DecoraGFCIStatusSensor(DecoraEntity, SensorEntity):
    """GFCI fault status enum sensor for D2GF1/D2GF2."""

    _attr_device_class = SensorDeviceClass.ENUM
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_options = GFCI_STATUS_OPTIONS

    def __init__(self, coordinator, data) -> None:
        """Init DecoraGFCIStatusSensor."""
        super().__init__(data=data, coordinator=coordinator)
        fault = data.get("fault", "")
        self._state = GFCI_STATUS_MAP.get(fault, "Unknown") if fault is not None else "Unknown"

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        device = self._get_device_data()
        if device:
            fault = device.get("fault", "")
            self._state = GFCI_STATUS_MAP.get(fault, "Unknown") if fault is not None else "Unknown"
        self.async_write_ha_state()

    @property
    def native_value(self) -> str | None:
        """Return the fault status."""
        return self._state

    @property
    def name_suffix(self) -> str | None:
        return "Fault Status"

    @property
    def unique_id_suffix(self) -> str | None:
        return "fault_status"