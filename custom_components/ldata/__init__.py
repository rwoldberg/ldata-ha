"""The LDATA integration."""
from __future__ import annotations
import logging
import re
import time

import voluptuous as vol

from homeassistant.components.lovelace.const import LOVELACE_DATA, MODE_STORAGE
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    ATTR_ENTITY_ID,
    CONF_PASSWORD,
    CONF_USERNAME,
    EVENT_CORE_CONFIG_UPDATE,
    EVENT_HOMEASSISTANT_STARTED,
    Platform,
)
from homeassistant.core import CoreState, Event, HomeAssistant, ServiceCall
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import entity_platform
from homeassistant.helpers.service import async_register_admin_service
import homeassistant.helpers.config_validation as cv
from homeassistant.helpers.storage import Store

from .card import CARD_URL, FRONTEND_URL_PATH, PANEL_CARD_FILENAME, async_serve_card
from .const import DECORA_ROOM_SUBENTRY_TYPE, DOMAIN, LOGGER_NAME, MANUFACTURER, PANEL_SUBENTRY_TYPE
from .coordinator import ENERGY_STORE_VERSION, LDATAUpdateCoordinator, energy_store_key
from .display_options import (
    async_options_changed,
    async_register_websocket,
    live_values,
    without_display,
)
from .ldata_base_entity import subentry_ids_by_unique_id
from .sidebar import async_follow_entries, async_update_sidebar_panel
from .ldata_service import (
    LDATAAuthError,
    LDATAConnectionError,
    LDATAService,
    TwoFactorRequired,
)

PLATFORMS: list[Platform] = [
    Platform.BINARY_SENSOR,
    Platform.BUTTON,
    Platform.FAN,
    Platform.LIGHT,
    Platform.SELECT,
    Platform.SENSOR,
    Platform.SWITCH,
    Platform.UPDATE,
]
_LOGGER = logging.getLogger(LOGGER_NAME)

# The integration is set up from config entries only; async_setup below takes
# nothing from configuration.yaml. Home Assistant's validation (hassfest)
# expects an integration that has async_setup to say so.
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

SERVICE_RESET_ENERGY = "reset_energy_baseline"
SERVICE_RESET_PANEL = "reset_panel_energy"
ATTR_DEVICE_ID = "device_id"
ATTR_VALUE = "value"
ATTR_BASELINE = "baseline"

SERVICE_RESET_ENERGY_SCHEMA = vol.Schema(
    {
        vol.Required(ATTR_ENTITY_ID): cv.entity_id,
        vol.Optional(ATTR_VALUE): vol.Coerce(float),
        vol.Optional(ATTR_BASELINE): vol.Coerce(float),
    }
)

SERVICE_RESET_PANEL_SCHEMA = vol.Schema(
    {
        vol.Required(ATTR_DEVICE_ID): cv.string,
    }
)


def _get_sensor_entity(hass: HomeAssistant, entity_id: str):
    """Look up a live LDATA sensor entity object via the entity platform registry.

    Avoids reaching into the private hass.data["entity_components"] dict, which
    is an internal HA implementation detail not guaranteed across core versions.
    """
    for platform in entity_platform.async_get_platforms(hass, DOMAIN):
        if platform.domain != "sensor":
            continue
        entity = platform.entities.get(entity_id)
        if entity:
            return entity
    return None


async def _async_reset_energy_baseline(hass: HomeAssistant, data) -> None:
    """Apply the reset_energy_baseline service to one LDATA energy sensor."""
    entity_id = data[ATTR_ENTITY_ID]
    new_value = data.get(ATTR_VALUE)
    new_baseline = data.get(ATTR_BASELINE)

    # Find the entity object through the entity platform, but only if
    # it belongs to one of our config entries.
    target_entity = None
    ent_reg = er.async_get(hass)
    ent_entry = ent_reg.async_get(entity_id)
    if ent_entry is not None and ent_entry.config_entry_id in hass.data[DOMAIN]:
        target_entity = _get_sensor_entity(hass, entity_id)

    if target_entity is None:
        _LOGGER.error(
            "Could not find entity %s — ensure it is an LDATA energy sensor",
            entity_id
        )
        return

    if not hasattr(target_entity, "_accept_next_value"):
        _LOGGER.error(
            "Entity %s does not support reset_energy_baseline",
            entity_id
        )
        return

    current = target_entity._state
    _LOGGER.warning(
        "reset_energy_baseline called for %s — current value: %s kWh",
        entity_id, current
    )

    is_daily = hasattr(target_entity, "_midnight_baseline")

    # 1. Forced baseline (daily sensors only)
    if new_baseline is not None:
        hourly_ledger = getattr(target_entity, "_hourly_ledger", None)
        if hourly_ledger is not None and hourly_ledger() is not None:
            _LOGGER.warning(
                "Cannot set baseline on %s — it follows the energy ledger "
                "and has no midnight baseline",
                entity_id,
            )
        elif is_daily:
            target_entity._midnight_baseline = new_baseline
            if hasattr(target_entity, "_monotonic_reject_since"):
                target_entity._monotonic_reject_since = None
            target_entity.async_write_ha_state()
            _LOGGER.warning(
                "Reset %s: forced midnight_baseline to %.3f kWh", entity_id, new_baseline
            )
        else:
            _LOGGER.warning("Cannot set baseline on %s — not a daily sensor", entity_id)

    # 2. Forced state value
    if new_value is not None:
        if hasattr(target_entity, "_last_accepted_ts"):
            # The plausibility guard measures from the forced value.
            target_entity._last_accepted_ts = time.time()
        target_entity._state = new_value
        target_entity._accept_next_value = False
        if hasattr(target_entity, "_ledger_anchor"):
            target_entity._ledger_anchor = None
        if hasattr(target_entity, "_consecutive_decrease"):
            target_entity._consecutive_decrease = 0
        if hasattr(target_entity, "_monotonic_reject_since"):
            target_entity._monotonic_reject_since = None
        # A spike held for confirmation, or rejected as implausible, before
        # the forced value is not confirmed against it.
        if hasattr(target_entity, "_pending_state"):
            target_entity._pending_state = None
        if hasattr(target_entity, "_implausible_rejections"):
            target_entity._implausible_rejections = 0
        target_entity.async_write_ha_state()
        _LOGGER.warning(
            "Reset %s: %.2f -> %.2f kWh (forced value)", entity_id, current or 0, new_value
        )

    # 3. Full auto-reset (no parameters)
    elif new_baseline is None and new_value is None:
        summary = _reset_energy_entity(target_entity, entity_id)
        _LOGGER.warning("reset_energy_baseline: %s", summary)


def _reset_energy_entity(entity, entity_id: str) -> str:
    """Apply a full auto-reset to one energy entity. Returns a summary log line.

    Clears all guard state so the entity re-establishes cleanly from the next
    API reading — the right behaviour after a factory reset where all hardware
    counters drop to zero simultaneously.

    Sensors that follow the LDATA energy ledger handle the reset themselves
    (see ledger_reset in sensor.py).
    """
    ledger_reset = getattr(entity, "ledger_reset", None)
    if ledger_reset is not None and (summary := ledger_reset()) is not None:
        return f"{entity_id}: {summary}"

    current = getattr(entity, "_state", None)
    is_daily = hasattr(entity, "_midnight_baseline")

    entity._accept_next_value = True
    if hasattr(entity, "_counter_reading"):
        # A forced value is not topped up with power×time at a demotion.
        entity._counter_reading = None
    if hasattr(entity, "_ledger_anchor"):
        entity._ledger_anchor = None
    if hasattr(entity, "_consecutive_decrease"):
        entity._consecutive_decrease = 0
    if hasattr(entity, "_consecutive_none"):
        entity._consecutive_none = 0
    if hasattr(entity, "_monotonic_reject_since"):
        entity._monotonic_reject_since = None
    if hasattr(entity, "_last_reported"):
        entity._last_reported = None

    if is_daily:
        entity._midnight_baseline = None
        if hasattr(entity, "_panel_baselines"):
            entity._panel_baselines = {}
        if hasattr(entity, "_last_breaker_deltas"):
            entity._last_breaker_deltas = {}
        entity._state = 0.0
        entity.async_write_ha_state()
        was = f"{current:.2f}" if current is not None else "?"
        return f"{entity_id}: daily cleared (was {was} kWh)"
    else:
        entity.async_write_ha_state()
        return f"{entity_id}: lifetime guard cleared (was {current} kWh)"


def _breaker_identifier_keys(breaker: dict) -> list[str]:
    """Return the device identifier values a breaker's device may carry.

    Current breaker devices are keyed by stable_id. id covers devices
    registered before stable_id existed (Leviton's 2.2.0 id-format change),
    and serialNumber covers devices registered before 2.0.9.
    """
    keys: list[str] = []
    for field in ("stable_id", "id", "serialNumber"):
        value = breaker.get(field)
        if value and str(value) not in keys:
            keys.append(str(value))
    return keys


def _resolve_reset_panel_id(identifiers, coordinators) -> str | None:
    """Resolve a device's identifiers to the id of the panel it belongs to.

    Identifier shapes:
      (DOMAIN, panel_id)            — panel device
      (DOMAIN, breaker_stable_id)   — breaker device (id or serialNumber
                                      on older registries)
      (DOMAIN, panel_id, ct_id)     — CT device
    A panel or a breaker's stable_id/id match wins over a serialNumber
    match, since serial numbers are not unique across breakers.
    """
    values: list[str] = []
    for identifier in identifiers:
        if len(identifier) < 2 or identifier[0] != DOMAIN:
            continue
        if len(identifier) == 3:
            # CT device — second element is always panel_id
            return identifier[1]
        values.append(str(identifier[1]))
    if not values:
        return None

    for field in ("panel", "stable_id", "id", "serialNumber"):
        for coord in coordinators:
            if field == "panel":
                for panel in coord.data.get("panels", []):
                    if str(panel.get("id")) in values:
                        return panel["id"]
                continue
            for breaker in coord.data.get("breakers", {}).values():
                value = breaker.get(field)
                if value and str(value) in values and breaker.get("panel_id"):
                    return breaker["panel_id"]
    return None


def _panel_device_identifiers(panel_id: str, coordinators) -> set[tuple]:
    """Return the device identifiers of a panel, its breakers and its CTs."""
    identifiers: set[tuple] = {(DOMAIN, panel_id)}
    for coord in coordinators:
        for breaker in coord.data.get("breakers", {}).values():
            if breaker.get("panel_id") == panel_id:
                identifiers.update(
                    (DOMAIN, key) for key in _breaker_identifier_keys(breaker)
                )
        for ct_id, ct_data in coord.data.get("cts", {}).items():
            if ct_data.get("panel_id") == panel_id:
                identifiers.add((DOMAIN, panel_id, ct_id))
    return identifiers


async def _async_register_frontend(hass: HomeAssistant) -> None:
    """Register the panel card as a genuine Lovelace resource, so users never
    need to copy the file into config/www or manually add it via Settings >
    Dashboards. The file itself is served from this integration's own www/
    folder (see card.py).

    Deliberately does NOT use frontend.add_extra_js_url() — that injects a
    raw `import()` into the index page, which races the rest of the
    frontend bundle: if Lovelace evaluates a card's config before that
    import resolves, it permanently marks the card as an unknown custom
    element and never rechecks, even after the module finishes loading a
    moment later. Registering as a proper Lovelace resource instead uses
    the same loading path Lovelace itself waits on before resolving card
    types, avoiding the race entirely.

    Guarded to run only once regardless of how many config entries this
    integration ends up with (e.g. one per residence) — async_setup runs
    once per HA process, but belt-and-suspenders since this is also called
    from the deferred STARTED-event listener.
    """
    if hass.data.get(DOMAIN, {}).get("_frontend_registered"):
        return
    hass.data.setdefault(DOMAIN, {})["_frontend_registered"] = True

    # The sidebar panel loads the card from this same URL, so a browser that
    # uses both runs the file once.
    versioned_url = await async_serve_card(hass)
    if versioned_url is None:
        return

    lovelace = hass.data.get(LOVELACE_DATA)
    if lovelace is None or lovelace.resource_mode != MODE_STORAGE:
        # No Lovelace data yet, or the dashboard is in legacy YAML mode —
        # the storage-backed resources collection used below doesn't apply
        # either way. Falls back to needing the manual install steps.
        _LOGGER.debug(
            "Lovelace storage mode not available — panel card is served at "
            "%s/%s but won't be auto-registered as a resource; add it "
            "manually via Settings > Dashboards > Resources if needed.",
            FRONTEND_URL_PATH, PANEL_CARD_FILENAME,
        )
        return

    resources = lovelace.resources
    try:
        # Lovelace loads this collection lazily, on the frontend's first
        # request. Read unloaded it looks empty, and creating an item into it
        # then saves over every resource the user already has.
        if not resources.loaded:
            await resources.async_load()
            resources.loaded = True

        ours = [
            resource
            for resource in resources.async_items()
            if resource["url"].split("?", 1)[0] == CARD_URL
        ]
        if not ours:
            await resources.async_create_item({"res_type": "module", "url": versioned_url})
            _LOGGER.info("Registered LDATA panel card as a Lovelace resource: %s", versioned_url)
            return

        # Keep one entry, pointed at this card. Earlier versions never updated
        # the ?v= after the first install (so upgrades kept running the cached
        # old card) and could add a duplicate per restart; with two entries the
        # browser loads both versions and whichever registers first wins.
        first, *duplicates = ours
        if first["url"] != versioned_url:
            await resources.async_update_item(first["id"], {"url": versioned_url})
            _LOGGER.info("Updated the LDATA panel card resource to %s", versioned_url)
        for duplicate in duplicates:
            await resources.async_delete_item(duplicate["id"])
            _LOGGER.info("Removed duplicate LDATA panel card resource %s", duplicate["url"])
    except Exception:
        _LOGGER.exception("Failed to auto-register the LDATA panel card as a Lovelace resource")


async def _async_unregister_frontend(hass: HomeAssistant) -> None:
    """Take the panel card's Lovelace resource out once no entry is left.

    Without entries the integration is not set up after a restart, so
    nothing serves the card's file any more; left in, the resource would fail
    to load on every page of the frontend. Dashboards that still hold the
    card show it as one that doesn't exist, as they would anyway.
    """
    hass.data.get(DOMAIN, {}).pop("_frontend_registered", None)
    lovelace = hass.data.get(LOVELACE_DATA)
    if lovelace is None or lovelace.resource_mode != MODE_STORAGE:
        return
    resources = lovelace.resources
    try:
        # As in _async_register_frontend: read unloaded, the collection
        # looks empty.
        if not resources.loaded:
            await resources.async_load()
            resources.loaded = True
        for resource in list(resources.async_items()):
            if resource["url"].split("?", 1)[0] == CARD_URL:
                await resources.async_delete_item(resource["id"])
                _LOGGER.info("Removed the LDATA panel card resource %s", resource["url"])
    except Exception:
        _LOGGER.exception("Failed to remove the LDATA panel card's Lovelace resource")


def _resolve_panel_id_for_device(
    device,
    existing_panel_ids: set[str],
    dev_reg,
    breaker_panels: dict[str, str] | None = None,
) -> str | None:
    """Resolve which panel a device belongs to.

    Panels and CTs carry their panel id in their identifiers. A breaker is
    resolved from breaker_panels (breaker id -> panel id, built from the
    current coordinator data) first, then from its persisted via_device_id
    link, which also covers a breaker whose panel is currently offline.

    The live data comes first because reconciliation runs before the
    platforms register their entities, and the platforms are what write
    via_device_id. A breaker device registered before its panel device
    existed (integration versions before 2.0.10 linked breakers with the
    via_device identifier tuple, which HA drops when the panel device does
    not exist yet) has no link at that point, and a breaker moved to another
    panel still links to the old one.
    """
    for identifier in device.identifiers:
        if identifier[0] != DOMAIN:
            continue
        if len(identifier) == 3:
            # CT device: (DOMAIN, panel_id, ct_id) — panel_id is right there.
            return identifier[1]
        if len(identifier) == 2 and identifier[1] in existing_panel_ids:
            # The panel device itself — its own identifier IS the panel id.
            return identifier[1]

    if breaker_panels:
        for identifier in device.identifiers:
            if identifier[0] != DOMAIN or len(identifier) != 2:
                continue
            panel_id = breaker_panels.get(identifier[1])
            if panel_id in existing_panel_ids:
                return panel_id

    if device.via_device_id:
        # Breaker — resolve via the panel device it's linked to.
        parent = dev_reg.async_get(device.via_device_id)
        if parent:
            for identifier in parent.identifiers:
                if identifier[0] == DOMAIN and identifier[1] in existing_panel_ids:
                    return identifier[1]

    return None


def _resolve_decora_room_id_for_device(device, mac_to_room: dict[str, str]) -> str | None:
    """Resolve which Decora room a device belongs to.

    Unlike _resolve_panel_id_for_device above, this can't work from the
    device registry alone — a Decora device's identifier is just (DOMAIN,
    mac) with no via_device_id, and room membership (residentialRoomId) is a
    Leviton-side device attribute, not something HA's registry encodes the
    way panel/breaker/CT relationships are via identifiers/via_device_id. So
    this needs mac_to_room, built fresh from the current coordinator data —
    a device that's dropped out of it (e.g. a transient API hiccup) simply
    isn't resolved this run; reconciliation runs on every setup, so it
    converges again on the next successful fetch.
    """
    for identifier in device.identifiers:
        if identifier[0] == DOMAIN and len(identifier) == 2 and identifier[1] in mac_to_room:
            return mac_to_room[identifier[1]]
    return None


async def _async_purge_orphaned_devices(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Remove this entry's devices that no longer have any entities.

    A device's `identifiers` changing (e.g. breaker devices moving from
    serialNumber-based to id-based identifiers, since Leviton's serialNumber
    field turned out not to be reliably unique) makes HA register a brand
    new device for the same physical hardware — every entity follows (same
    unique_id, so same entity_id), but the old device record isn't deleted
    automatically; it just lingers with zero entities. Run this AFTER
    platform setup so entities have already been re-linked to their new
    device before we decide what's actually orphaned.
    """
    dev_reg = dr.async_get(hass)
    ent_reg = er.async_get(hass)

    devices = list(dr.async_entries_for_config_entry(dev_reg, entry.entry_id))
    removed = 0
    for device in devices:
        if er.async_entries_for_device(ent_reg, device.id, include_disabled_entities=True):
            continue
        dev_reg.async_remove_device(device.id)
        removed += 1

    if removed:
        _LOGGER.info(
            "Removed %d orphaned device(s) with no remaining entities "
            "(likely left behind by a device-identity change)",
            removed,
        )


async def _async_purge_stale_breaker_duplicates(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: LDATAUpdateCoordinator
) -> None:
    """Remove devices left behind by Leviton's 2.2.0 breaker id-format change.

    ldata_service.py's _stable_breaker_id() normalizes device identity going
    forward so a breaker's entities land back on its original (pre-2.2.0)
    device — confirmed working via a real user's diagnostics dump — but
    that's forward-looking only: it doesn't touch device/entity registry
    rows already created under the raw (suffixed) id before that fix
    existed. Those rows don't naturally reach "zero entities" just because
    the integration stopped recomputing that identity — they were already
    fully populated — so _async_purge_orphaned_devices (which only removes
    devices with zero remaining entities) can't reach them either. This
    finds and removes exactly the superseded half of each such pair.

    Deliberately narrow: only ever removes a device when its identifier is
    the OLD raw (pre-normalization) id for a breaker Leviton is CURRENTLY
    reporting, and only when a sibling device using that same breaker's
    CURRENT stable_id also exists — i.e. only the half of a pair this exact
    migration created, confirmed to already have a live replacement. A
    breaker whose id has never changed format, or one with no known
    replacement device, is never touched.
    """
    if not coordinator.data:
        return

    dev_reg = dr.async_get(hass)
    device_id_by_identifier: dict[str, str] = {}
    for device in dr.async_entries_for_config_entry(dev_reg, entry.entry_id):
        for identifier in device.identifiers:
            if identifier[0] == DOMAIN and len(identifier) == 2:
                device_id_by_identifier[identifier[1]] = device.id

    removed = 0
    for breaker in coordinator.data.get("breakers", {}).values():
        raw_id = breaker.get("id")
        stable_id = breaker.get("stable_id")
        if not raw_id or not stable_id or raw_id == stable_id:
            continue  # this breaker's id has never changed format
        stale_device_id = device_id_by_identifier.get(raw_id)
        current_device_id = device_id_by_identifier.get(stable_id)
        if not stale_device_id or not current_device_id or stale_device_id == current_device_id:
            continue  # no leftover pair here — nothing to clean up
        dev_reg.async_remove_device(stale_device_id)
        removed += 1
        _LOGGER.info(
            "Removed superseded device for breaker '%s' (old id %s, now %s)",
            breaker.get("name", raw_id), raw_id, stable_id,
        )

    if removed:
        _LOGGER.info(
            "Removed %d device(s) left over from Leviton's 2.2.0 breaker "
            "id-format change",
            removed,
        )


def _legacy_breaker_serials(coordinator: LDATAUpdateCoordinator) -> set[str]:
    """Return the serial numbers that only old breaker devices are keyed by.

    Breaker devices used Leviton's serialNumber as their identifier before
    2.0.9, which switched to the breaker id (now stable_id) because serial
    numbers are not unique. Every entity a platform still provides moved to
    the new device when it was next registered. The old device stays behind
    holding only entities no platform creates anymore (e.g. a breaker
    frequency sensor, or a breaker switch while breaker control is off),
    so the zero-entity purge never removes it. It has no via_device_id.

    A serial that is also a current panel, breaker or CT id is left out, so
    a live device is never mistaken for an old one.
    """
    if not coordinator.data:
        return set()
    current_ids: set[str] = set()
    serials: set[str] = set()
    for panel in coordinator.data.get("panels", []):
        if panel.get("id"):
            current_ids.add(str(panel["id"]))
    for breaker_key, breaker in coordinator.data.get("breakers", {}).items():
        for breaker_id in (breaker.get("stable_id"), breaker.get("id"), breaker_key):
            if breaker_id:
                current_ids.add(str(breaker_id))
        if breaker.get("serialNumber"):
            serials.add(str(breaker["serialNumber"]))
    for ct_key in coordinator.data.get("cts", {}):
        current_ids.add(str(ct_key))
    for dev_key, dev in coordinator.data.get("decora_devices", {}).items():
        current_ids.add(str(dev.get("mac") or dev_key))
        current_ids.add(str(dev_key))
    return serials - current_ids


def _is_legacy_breaker_device(device, legacy_serials: set[str]) -> bool:
    """Return whether a device is an old serialNumber-keyed breaker device."""
    if not device.identifiers or device.via_device_id:
        return False
    return all(
        identifier[0] == DOMAIN
        and len(identifier) == 2
        and identifier[1] in legacy_serials
        for identifier in device.identifiers
    )


async def _async_purge_legacy_breaker_devices(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: LDATAUpdateCoordinator
) -> None:
    """Remove old serialNumber-keyed breaker devices and their dead entities.

    See _legacy_breaker_serials. Runs after platform setup, so a device that
    any platform registered a live entity on this run is kept.
    """
    legacy_serials = _legacy_breaker_serials(coordinator)
    if not legacy_serials:
        return

    live_entity_ids: set[str] = set()
    for platform in entity_platform.async_get_platforms(hass, DOMAIN):
        if platform.config_entry and platform.config_entry.entry_id == entry.entry_id:
            live_entity_ids.update(platform.entities)

    dev_reg = dr.async_get(hass)
    ent_reg = er.async_get(hass)
    removed = 0
    for device in list(dr.async_entries_for_config_entry(dev_reg, entry.entry_id)):
        if not _is_legacy_breaker_device(device, legacy_serials):
            continue
        entities = er.async_entries_for_device(
            ent_reg, device.id, include_disabled_entities=True
        )
        if any(ent.entity_id in live_entity_ids for ent in entities):
            continue
        for ent in entities:
            ent_reg.async_remove(ent.entity_id)
        dev_reg.async_remove_device(device.id)
        removed += 1
        _LOGGER.info(
            "Removed old breaker device '%s' %s and %d entit(y/ies) no "
            "platform provides anymore",
            device.name, device.identifiers, len(entities),
        )

    if removed:
        _LOGGER.info(
            "Removed %d breaker device(s) left over from serial-number-based "
            "device identifiers",
            removed,
        )


def _sync_device_firmware_versions(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: LDATAUpdateCoordinator
) -> None:
    """Push firmware version changes from live data into the device registry.

    HA only reads an entity's device_info when the entity is first added
    (entity_platform's registry write at setup/reload) — it never re-reads
    it on later coordinator updates. Without this, a firmware update
    reported by Leviton (panel, breaker, or Decora device) would only show
    up in HA after a manual integration reload. Registered as a coordinator
    listener in async_setup_entry so it runs on every live data push.
    """
    if not coordinator.data:
        return

    dev_reg = dr.async_get(hass)
    devices_by_identifier: dict[str, dr.DeviceEntry] = {}
    for device in dr.async_entries_for_config_entry(dev_reg, entry.entry_id):
        for identifier in device.identifiers:
            if identifier[0] == DOMAIN and len(identifier) == 2:
                devices_by_identifier[identifier[1]] = device

    def _sync(identity_key, sw_version) -> None:
        if not identity_key or not sw_version:
            return
        device = devices_by_identifier.get(str(identity_key))
        if device is not None and device.sw_version != sw_version:
            dev_reg.async_update_device(device.id, sw_version=sw_version)

    for panel in coordinator.data.get("panels", []):
        _sync(panel.get("id"), panel.get("firmware"))

    for breaker in coordinator.data.get("breakers", {}).values():
        _sync(breaker.get("stable_id") or breaker.get("id"), breaker.get("firmware"))

    for decora in coordinator.data.get("decora_devices", {}).values():
        _sync(decora.get("mac") or decora.get("id"), decora.get("version"))


def _live_device_identifiers(data: dict) -> set[tuple[str, ...]]:
    """Return the device identifiers the integration currently registers.

    Mirrors each entity class's device_info: panels as (DOMAIN, panel_id),
    breakers as (DOMAIN, stable_id or id) (ldata_entity.py), CTs as
    (DOMAIN, panel_id, ct_id) (ldata_ct_entity.py) and Decora devices as
    (DOMAIN, mac or id) (decora_entity.py). Elements are normalized to str
    so ids restored from the registry's JSON storage compare equal
    regardless of their original type.
    """
    live: set[tuple[str, ...]] = set()

    for panel in data.get("panels") or []:
        if panel.get("id"):
            live.add((DOMAIN, str(panel["id"])))

    for breaker in (data.get("breakers") or {}).values():
        breaker_id = breaker.get("stable_id") or breaker.get("id")
        if breaker_id:
            live.add((DOMAIN, str(breaker_id)))

    for ct in (data.get("cts") or {}).values():
        if ct.get("panel_id") and ct.get("id") is not None:
            live.add((DOMAIN, str(ct["panel_id"]), str(ct["id"])))

    for decora in (data.get("decora_devices") or {}).values():
        decora_id = decora.get("mac") or decora.get("id")
        if decora_id:
            live.add((DOMAIN, str(decora_id)))

    return live


def _device_fetch_sources(device: dr.DeviceEntry) -> set[str]:
    """Return the fetches whose data decides whether a device is live.

    CT identifiers are (DOMAIN, panel_id, ct_id). Panel, breaker and Decora
    identifiers are all (DOMAIN, id), so the registered model tells them
    apart: Decora entities register a model from LDATAService.DECORA_MODELS,
    which the service never reports for a panel or breaker. A device with no
    model could be either.
    """
    sources: set[str] = set()
    for identifier in device.identifiers:
        if identifier[0] != DOMAIN:
            continue
        if len(identifier) == 3:
            sources.add(LDATAService.FETCH_PANELS)
        elif device.model in LDATAService.DECORA_MODELS:
            sources.add(LDATAService.FETCH_DECORA)
        elif device.model is None:
            sources.update((LDATAService.FETCH_PANELS, LDATAService.FETCH_DECORA))
        else:
            sources.add(LDATAService.FETCH_PANELS)
    return sources


async def async_remove_config_entry_device(
    hass: HomeAssistant, config_entry: ConfigEntry, device_entry: dr.DeviceEntry
) -> bool:
    """Allow the user to delete a device Leviton no longer reports.

    Without this hook HA refuses every manual device removal for this
    integration. Devices left behind by an identifier change (e.g. breaker
    devices keyed by the legacy serialNumber identifier) are not always
    caught by the automatic purges in async_setup_entry, so users need a
    way to delete them from the UI.

    A device is removable only if none of its identifiers matches a panel,
    breaker, CT or Decora device in the coordinator's current data. Live
    devices are refused because the platforms would re-create them.

    Absence from the data only means "no longer reported" when the fetch
    that would have reported the device completed without errors: the
    service logs and continues on panel/Decora fetch errors, leaving those
    devices out of the data. If a fetch the device could belong to (see
    _device_fetch_sources) was incomplete, or the data carries no fetch
    status, the affected listings are re-read with
    LDATAService.fetch_device_inventory and the device must be absent from
    those too. status() does not run again while the WebSocket is up, so
    this re-read is what lets removal work after a transient fetch failure
    at startup without reloading the entry. Removal is refused when the
    entry is not loaded, the coordinator has no data yet, or the re-read
    fails. Every refusal is logged at info level with its reason.
    """
    name = device_entry.name_by_user or device_entry.name or device_entry.id
    coordinator = hass.data.get(DOMAIN, {}).get(config_entry.entry_id)
    if coordinator is None or not coordinator.data:
        _LOGGER.info(
            "Refusing to remove device %s: the LDATA entry is not loaded or has no data yet",
            name,
        )
        return False

    data = coordinator.data
    live = _live_device_identifiers(data)
    if _has_live_identifier(device_entry, live):
        _LOGGER.info(
            "Refusing to remove device %s: Leviton still reports it", name
        )
        return False

    incomplete = data.get(LDATAService.INCOMPLETE_FETCHES)
    if incomplete is None:
        incomplete = (LDATAService.FETCH_PANELS, LDATAService.FETCH_DECORA)
    unverified = _device_fetch_sources(device_entry).intersection(incomplete)
    if not unverified:
        return True

    sources = ", ".join(sorted(unverified))
    _LOGGER.info(
        "Device %s is missing from the LDATA data, but the %s fetch was incomplete; "
        "re-reading it before removal",
        name,
        sources,
    )
    try:
        inventory, failed = await hass.async_add_executor_job(
            coordinator.service.fetch_device_inventory, unverified
        )
    except Exception as err:  # noqa: BLE001 - an unexpected payload shape must refuse, not raise into the UI
        _LOGGER.info(
            "Refusing to remove device %s: the %s fetch is incomplete and re-reading it failed: %s",
            name,
            sources,
            err,
        )
        return False
    if failed:
        _LOGGER.info(
            "Refusing to remove device %s: the %s fetch is incomplete and re-reading it failed",
            name,
            ", ".join(sorted(failed)),
        )
        return False
    if _has_live_identifier(device_entry, _live_device_identifiers(inventory)):
        _LOGGER.info(
            "Refusing to remove device %s: Leviton still reports it (found by re-reading the %s fetch)",
            name,
            sources,
        )
        return False
    return True


def _has_live_identifier(
    device_entry: dr.DeviceEntry, live: set[tuple[str, ...]]
) -> bool:
    """Return True if any of the device's ldata identifiers is in live."""
    return any(
        identifier[0] == DOMAIN and tuple(str(part) for part in identifier) in live
        for identifier in device_entry.identifiers
    )


# The options that hold import-sensor unique ids (see sensor.py).
_UID_LIST_OPTIONS = ("confirmed_solar_import_uids", "suppressed_import_uids")


def _has_prefix(unique_id, username: str) -> bool:
    """Return whether a unique id starts with "<username>-", in any letter case."""
    prefix = username + "-"
    return isinstance(unique_id, str) and unique_id[: len(prefix)].casefold() == prefix.casefold()


def _plan_unique_id_migration(
    registered: list[tuple[str, str, str]],
    username: str,
    userid: str,
    holder_of,
) -> list[tuple[str, str]] | None:
    """Plan moving one entry's unique ids from the email prefix to the user id prefix.

    registered holds (entity_id, domain, unique_id) for each of the entry's
    entities; holder_of(domain, unique_id) returns the entity_id of the
    registry entry that has that unique id, or None. Returns the
    (entity_id, new unique id) moves.

    The entry's username is matched in any letter case: a reauth stores the
    email as typed, so an entry can have entities under two casings of it,
    the current one live and the older ones orphaned. When several map to
    the same new unique id, the one under the current casing moves and the
    others stay as they are. A new unique id this entry already uses (moved
    earlier, or created since) is left alone. One that another entry uses
    (two entries of the same account covering the same devices) means this
    entry can't move without taking those entities from it: returns None,
    and nothing moves.
    """
    own = {entity_id for entity_id, _domain, _unique_id in registered}
    groups: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for entity_id, domain, unique_id in registered:
        if _has_prefix(unique_id, username):
            new_unique_id = f"{userid}-{unique_id[len(username) + 1:]}"
            groups.setdefault((domain, new_unique_id), []).append((entity_id, unique_id))

    moves: list[tuple[str, str]] = []
    for (domain, new_unique_id), group in groups.items():
        holder = holder_of(domain, new_unique_id)
        if holder is not None:
            if holder not in own:
                return None
            continue
        if len(group) > 1:
            group = [item for item in group if item[1].startswith(username + "-")]
            if len(group) != 1:
                continue
        moves.append((group[0][0], new_unique_id))
    return moves


def _migrated_uid_list(unique_ids, username: str, userid: str) -> list:
    """Return an options list of unique ids with the email prefix replaced by the user id."""
    migrated: list = []
    for unique_id in unique_ids:
        if _has_prefix(unique_id, username):
            unique_id = f"{userid}-{unique_id[len(username) + 1:]}"
        if unique_id not in migrated:
            migrated.append(unique_id)
    return migrated


async def _async_migrate_unique_id_prefix(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: LDATAUpdateCoordinator
) -> None:
    """Key this entry's entities on the Leviton user id instead of the account email.

    Every unique id started with the email the account was set up with.
    Home Assistant's guidelines rule out emails as unique ids: they put the
    address into the entity registry, the entry's options and error
    messages, and a reauth that stores the email in another letter case
    made every entity a new one. The user id names the same account and
    doesn't change.

    Moves this entry's registry entries and the unique ids kept in its
    options, before the platforms set up, then sets the coordinator's
    prefix the platforms use. Runs on every setup and moves only what is
    still under the email, so it converges like the other reconciliations
    here. If another entry already uses the new unique ids (see
    _plan_unique_id_migration), this entry keeps the email prefix.
    """
    username = entry.data.get("email", entry.data.get(CONF_USERNAME)) or ""
    userid = str(entry.data.get("userid") or "")
    coordinator.unique_id_prefix = username
    if not username or not userid:
        return

    ent_reg = er.async_get(hass)
    registered = [
        (ent.entity_id, ent.domain, ent.unique_id)
        for ent in er.async_entries_for_config_entry(ent_reg, entry.entry_id)
    ]
    moves = _plan_unique_id_migration(
        registered,
        username,
        userid,
        lambda domain, unique_id: ent_reg.async_get_entity_id(domain, DOMAIN, unique_id),
    )
    if moves is None:
        _LOGGER.warning(
            "Another LDATA entry for the same Leviton account already has entities "
            "for this entry's devices; this entry's entities stay keyed by the "
            "account email"
        )
        return

    for entity_id, new_unique_id in moves:
        ent_reg.async_update_entity(entity_id, new_unique_id=new_unique_id)

    options = dict(entry.options)
    for key in _UID_LIST_OPTIONS:
        if key in options:
            options[key] = _migrated_uid_list(options[key], username, userid)
    if options != dict(entry.options):
        hass.config_entries.async_update_entry(entry, options=options)

    if moves:
        _LOGGER.info(
            "Moved the unique ids of %d entities from the account email to the Leviton user id",
            len(moves),
        )
    coordinator.unique_id_prefix = userid


async def _async_reconcile_subentries(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: LDATAUpdateCoordinator
) -> None:
    """Ensure every discovered panel and Decora room has a matching config
    subentry, and move any pre-subentry devices/entities into theirs.

    Panels and Decora devices are unrelated product lines sharing one config
    entry, each grouped by its own natural key — panel id for panels/CTs/
    breakers, Leviton's own residentialRoomId for Decora devices (there's no
    panel to group those under). Safe to call on every setup —
    devices/entities that already have a config_subentry_id are left alone,
    so this converges naturally without needing a separate "have I migrated"
    flag. No-ops entirely on an HA core old enough not to support subentries
    at all.
    """
    try:
        from homeassistant.config_entries import ConfigSubentry
    except ImportError:
        return  # HA core predates config subentries — nothing to do.

    if not coordinator.data:
        return

    existing_panel = subentry_ids_by_unique_id(entry, PANEL_SUBENTRY_TYPE)
    existing_room = subentry_ids_by_unique_id(entry, DECORA_ROOM_SUBENTRY_TYPE)

    for panel in coordinator.data.get("panels", []):
        panel_id = panel.get("id")
        if not panel_id or panel_id in existing_panel:
            continue
        subentry = ConfigSubentry(
            data={},
            subentry_type=PANEL_SUBENTRY_TYPE,
            title=panel.get("name") or panel_id,
            unique_id=panel_id,
        )
        hass.config_entries.async_add_subentry(entry, subentry)
        existing_panel[panel_id] = subentry.subentry_id
        _LOGGER.info(
            "Created config subentry for panel '%s' (%s)", subentry.title, panel_id
        )

    # Only rooms that currently have at least one Decora device — rooms is
    # every room Leviton knows about for the residence (kitchen, bedroom,
    # etc., most of which have no smart devices in them), not just the ones
    # relevant here; a subentry per room regardless would clutter Devices &
    # Services with empty groups nobody asked for. Room ids are coerced to
    # str throughout — Leviton's API has previously returned other ids
    # (residence, panel) as raw JSON numbers rather than strings, and
    # ConfigSubentry.unique_id needs to compare equal run over run.
    room_names = {str(k): v for k, v in coordinator.data.get("rooms", {}).items()}
    device_room_ids: set[str] = set()
    mac_to_room: dict[str, str] = {}
    for dev_id, dev in coordinator.data.get("decora_devices", {}).items():
        room_id = dev.get("residentialRoomId")
        if not room_id:
            continue
        room_id = str(room_id)
        device_room_ids.add(room_id)
        mac_to_room[str(dev.get("mac") or dev_id)] = room_id

    for room_id in device_room_ids:
        if room_id in existing_room:
            continue
        title = room_names.get(room_id) or f"Room {room_id}"
        subentry = ConfigSubentry(
            data={},
            subentry_type=DECORA_ROOM_SUBENTRY_TYPE,
            title=title,
            unique_id=room_id,
        )
        hass.config_entries.async_add_subentry(entry, subentry)
        existing_room[room_id] = subentry.subentry_id
        _LOGGER.info(
            "Created config subentry for Decora room '%s' (%s)", title, room_id
        )

    if not existing_panel and not existing_room:
        return

    dev_reg = dr.async_get(hass)
    ent_reg = er.async_get(hass)
    existing_panel_ids = set(existing_panel)

    # Breaker id -> panel id from the live data, under both the stable id
    # (the device identifier since 2.2.0 normalization) and the raw id
    # (identifier of breaker devices registered before it).
    breaker_panels: dict[str, str] = {}
    for breaker_key, breaker in coordinator.data.get("breakers", {}).items():
        panel_id = breaker.get("panel_id")
        if not panel_id:
            continue
        for breaker_id in (breaker.get("stable_id"), breaker.get("id"), breaker_key):
            if breaker_id:
                breaker_panels[str(breaker_id)] = str(panel_id)

    legacy_serials = _legacy_breaker_serials(coordinator)

    # Config-entry-level subentries (ConfigSubentry, async_add_subentry — the
    # create step above) and device/entity-registry-level subentry support
    # (DeviceEntry.config_subentry_id, RegistryEntry.config_subentry_id)
    # apparently didn't land in the same HA release — the subentries just
    # created above are real either way and will scope newly-created
    # devices/entities going forward, but backfilling pre-existing ones only
    # works once the running core's registries actually carry the field.
    # device_subentry ends up covering every device that resolves to a panel,
    # not just ones actually moved in this call — a device already carrying
    # the right config_subentry_id from a prior run still needs to be in
    # here, so the entity loop below can catch up any of its entities that
    # didn't get migrated alongside it (e.g. if entity-registry subentry
    # support landed on this HA core after device-registry support did, or a
    # previous run's entity pass was interrupted). Otherwise entity
    # migration would only ever get one shot, on the same run its device
    # was first moved, with no way to retry on a later load.
    devices = dr.async_entries_for_config_entry(dev_reg, entry.entry_id)
    unresolved = 0
    no_subentry_support = 0
    device_subentry: dict[str, str] = {}
    devices_to_move: list = []
    for device in devices:
        panel_id = _resolve_panel_id_for_device(
            device, existing_panel_ids, dev_reg, breaker_panels
        )
        subentry_id = existing_panel.get(panel_id) if panel_id else None
        if not subentry_id:
            # Not a panel-family device (or its panel isn't known this run)
            # — try Decora room resolution before giving up on it.
            room_id = _resolve_decora_room_id_for_device(device, mac_to_room)
            subentry_id = existing_room.get(room_id) if room_id else None
        # Catch per-device, not around the whole loop — device_subentry_id
        # support can be missing on some HA cores (see the warning below),
        # and a broad try/except around the entire loop would silently stop
        # processing every device that comes after the first failure in
        # iteration order (and skip the entity-migration pass entirely,
        # since that runs after this loop) instead of just skipping the
        # one device that doesn't support it.
        try:
            if not subentry_id:
                if _is_legacy_breaker_device(device, legacy_serials):
                    # Removed after platform setup by
                    # _async_purge_legacy_breaker_devices.
                    _LOGGER.debug(
                        "Leaving old breaker device '%s' %s out of the "
                        "subentries",
                        device.name, device.identifiers,
                    )
                    continue
                if device.config_subentry_id is None:
                    unresolved += 1
                    _LOGGER.warning(
                        "Could not resolve a panel or Decora room for device '%s' "
                        "(%s) — leaving it out of any subentry. identifiers=%s "
                        "via_device_id=%s",
                        device.name, device.id, device.identifiers, device.via_device_id,
                    )
                continue
            if device.config_subentry_id != subentry_id:
                devices_to_move.append(device)
            device_subentry[device.id] = subentry_id
        except AttributeError:
            # debug, not warning — this is a known, permanent-until-HA-updates
            # condition on some HA core versions (subentries work at the
            # integration/creation-time level, but this core's device
            # registry doesn't yet support updating config_subentry_id on an
            # already-existing device). Re-attempted every setup since there's
            # no persistent "already told you" flag, so warning-level here
            # would repeat the same noise on every single restart forever.
            no_subentry_support += 1
            _LOGGER.debug(
                "This Home Assistant core doesn't support config_subentry_id "
                "on device '%s' (%s) yet — leaving it out of its subentry "
                "until HA is updated further.",
                device.name, device.id,
            )

    if no_subentry_support:
        _LOGGER.debug(
            "%d device(s) could not be moved into their subentry — "
            "this Home Assistant core supports config subentries at the "
            "integration level, but its device registry doesn't yet carry "
            "config_subentry_id on individual devices. Newly-created "
            "devices are unaffected.",
            no_subentry_support,
        )

    if not device_subentry:
        if not unresolved:
            _LOGGER.debug("No devices found for this entry — nothing to reconcile.")
        return

    # Entities move before their devices. When a device changes subentry, the
    # entity registry removes the device's entities that are still in the old
    # subentry (HA 2026.8+); the platforms then re-create them from the
    # deleted-entity records. Moving the entities first leaves nothing for it
    # to remove.
    moved = 0
    no_subentry_support = 0
    for ent_entry in er.async_entries_for_config_entry(ent_reg, entry.entry_id):
        if not ent_entry.device_id:
            continue
        # Re-check even entities that already carry a subentry, not just
        # unassigned ones — a breaker moved to a different panel (in the
        # Leviton account, not in HA) gets its device re-resolved to the
        # new panel's subentry above, but its entities would otherwise
        # keep pointing at the panel they were first migrated to,
        # forever, since a plain "only migrate if None" check has no way
        # to notice the device it belongs to has since moved.
        subentry_id = device_subentry.get(ent_entry.device_id)
        if not subentry_id:
            continue
        # Caught per-entity for the same reason as the device loop above —
        # one entity lacking config_subentry_id support shouldn't stop the
        # rest of the batch from being migrated. Wraps the *read* of
        # ent_entry.config_subentry_id too, not just the update call —
        # device- and entity-registry subentry support can land on different
        # HA releases (confirmed true for at least one real HA core: device
        # support missing, entity support unconfirmed), so the read itself
        # could just as easily be what's unsupported here.
        try:
            if ent_entry.config_subentry_id == subentry_id:
                continue
            ent_reg.async_update_entity(ent_entry.entity_id, config_subentry_id=subentry_id)
            moved += 1
        except AttributeError:
            no_subentry_support += 1

    for device in devices_to_move:
        dev_reg.async_update_device(
            device.id, new_config_subentry_id=device_subentry[device.id]
        )

    if no_subentry_support:
        # debug, not warning — same reasoning as the device loop above: a
        # known, permanent-until-HA-updates condition that would otherwise
        # repeat identical noise on every single restart forever.
        _LOGGER.debug(
            "%d entit(y/ies) could not be moved into their subentry "
            "— this HA core's entity registry doesn't support "
            "config_subentry_id yet. They'll show under their device but "
            "won't be grouped by subentry themselves until HA is updated "
            "further.",
            no_subentry_support,
        )

    if moved or devices_to_move:
        _LOGGER.info(
            "Migrated %d device(s) / %d entities into panel/room subentries",
            len(devices_to_move), moved,
        )


def _async_ensure_panel_devices(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: LDATAUpdateCoordinator
) -> None:
    """Pre-create each panel's device registry entry before any platform
    sets up breaker/CT entities.

    Breaker (ldata_entity.py) and CT (ldata_ct_entity.py) device_info link
    to their panel via via_device_id, which — unlike the deprecated
    via_device (identifiers-tuple) form it replaces — requires the panel's
    actual device registry id to already exist; HA no longer resolves a
    not-yet-created device from identifiers on our behalf. Panel entities
    themselves are added in the same platform batch as breakers, sometimes
    after them (see add_entities_grouped_by_panel), so we can't rely on a
    panel's own device_info to register it first. Called before
    async_forward_entry_setups so this always wins that race.
    """
    if not coordinator.data:
        return

    dev_reg = dr.async_get(hass)
    subentry_by_panel = subentry_ids_by_unique_id(entry, PANEL_SUBENTRY_TYPE)
    for panel in coordinator.data.get("panels", []):
        panel_id = panel.get("id")
        if not panel_id:
            continue
        dev_reg.async_get_or_create(
            config_entry_id=entry.entry_id,
            config_subentry_id=subentry_by_panel.get(panel_id),
            identifiers={(DOMAIN, panel_id)},
            name=panel.get("name", "Unknown Panel"),
            manufacturer=MANUFACTURER,
            model=panel.get("model"),
            sw_version=panel.get("firmware"),
        )


async def _async_reset_panel_energy(hass: HomeAssistant, target_device_id: str) -> None:
    """Reset all energy sensors for a WHEM panel after a factory reset.

    Accepts any device belonging to the panel — the panel itself, a
    breaker, or a CT.  Resolves the panel id, then resets
    every daily and lifetime energy sensor associated with that panel.
    """
    dev_reg = dr.async_get(hass)
    ent_reg = er.async_get(hass)

    device = dev_reg.async_get(target_device_id)
    if not device:
        _LOGGER.error("reset_panel_energy: device %s not found", target_device_id)
        return

    coordinators = [
        coord for coord in hass.data[DOMAIN].values()
        if isinstance(coord, LDATAUpdateCoordinator) and coord.data
    ]
    panel_id = _resolve_reset_panel_id(device.identifiers, coordinators)

    if not panel_id:
        _LOGGER.error(
            "reset_panel_energy: could not resolve panel for device '%s' (%s). "
            "Select the WHEM panel device, or any breaker/CT that belongs to it.",
            device.name, target_device_id
        )
        return

    panel_device_identifiers = _panel_device_identifiers(panel_id, coordinators)

    # Walk every sensor entity in every ldata config entry and reset
    # the ones whose device identifier is in the panel set.
    reset_lines: list[str] = []
    for entry_id, coord in hass.data[DOMAIN].items():
        if not isinstance(coord, LDATAUpdateCoordinator):
            continue
        for ent_entry in er.async_entries_for_config_entry(ent_reg, entry_id):
            if ent_entry.domain != "sensor" or not ent_entry.device_id:
                continue
            ent_device = dev_reg.async_get(ent_entry.device_id)
            if not ent_device:
                continue
            if not ent_device.identifiers.intersection(panel_device_identifiers):
                continue
            entity = _get_sensor_entity(hass, ent_entry.entity_id)
            if entity is None or not hasattr(entity, "_accept_next_value"):
                continue
            reset_lines.append(_reset_energy_entity(entity, ent_entry.entity_id))

    if reset_lines:
        _LOGGER.warning(
            "reset_panel_energy: reset %d energy sensors for panel %s (%s):\n  %s",
            len(reset_lines), device.name, panel_id,
            "\n  ".join(reset_lines)
        )
    else:
        _LOGGER.warning(
            "reset_panel_energy: no energy sensors found for panel %s (%s). "
            "Ensure the integration is loaded and the panel has sensors.",
            device.name, panel_id
        )


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """Set up the LDATA integration (runs once per HA process, independent
    of any config entry).

    Registers the panel card's frontend resources here rather than in
    async_setup_entry — that runs once per config entry (e.g. once per
    residence, per the residence picker), but frontend registration should
    only ever happen once. The Lovelace resource is deferred until HA has
    fully started if it hasn't yet, since Lovelace's storage-backed resources
    collection isn't reliably available during early boot.
    """
    # The sidebar panel, for the entries that ask for one, is registered right
    # away rather than when an entry finishes loading: a browser already
    # showing that page is sent to the default dashboard if the panel is not
    # there once Home Assistant is up. The card's files have to be served by
    # then too.
    await async_serve_card(hass)
    await async_update_sidebar_panel(hass)
    async_register_websocket(hass)

    async def _on_core_config_update(event: Event) -> None:
        # The sidebar title is in the server's language.
        if "language" in event.data:
            await async_update_sidebar_panel(hass)

    hass.bus.async_listen(EVENT_CORE_CONFIG_UPDATE, _on_core_config_update)
    # An entry that is not loaded has no options listener of its own.
    async_follow_entries(hass)

    if hass.state == CoreState.running:
        await _async_register_frontend(hass)
    else:
        async def _on_started(_event) -> None:
            await _async_register_frontend(hass)

        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, _on_started)
    return True


# Versions from April 2023 to October 2025 titled entries with the repr of a
# (username, password[, three_phase]) tuple, e.g.
#   Leviton LDATA (('user@example.com', 'hunter2', False))
# Clean titles use single parentheses, so the double-paren shape identifies a
# legacy title without needing to find the password inside it. Searching for
# the password misses ones that repr() escaped (backslashes, mixed quotes) and
# can rename a title the user chose if a short password happens to be a
# substring of it.
_LEGACY_TITLE = re.compile(r"^Leviton LDATA \(\(.*\)\)$", re.DOTALL)


def _title_without_password(entry: ConfigEntry) -> str | None:
    """Return a replacement title if the entry still has a legacy password title.

    Titles are shown in the UI and written to logs and diagnostics, and
    nothing rewrote them when the config flow was fixed.
    """
    if not _LEGACY_TITLE.match(entry.title):
        return None
    username = entry.data.get("email", entry.data.get(CONF_USERNAME))
    if not username:
        return None
    new_title = f"Leviton LDATA ({username})"
    # A username that itself starts with "(" can produce a clean title that
    # still matches the pattern; don't "rename" to the same value.
    if new_title == entry.title:
        return None
    return new_title


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up LDATA from a config entry."""

    hass.data.setdefault(DOMAIN, {})

    if (title := _title_without_password(entry)) is not None:
        hass.config_entries.async_update_entry(entry, title=title)
        _LOGGER.warning(
            "The title of this LDATA entry contained the account password and "
            "has been renamed; consider changing the password"
        )

    # Handle backward compatibility for username/email field
    username = entry.data.get("email", entry.data.get(CONF_USERNAME))

    # Entries created by 1.x stored only username/password. Version 2.x expects
    # token metadata and otherwise enters a reauth loop before trying those
    # still-valid stored credentials. Migrate that legacy shape once.
    if not entry.data.get("refresh_token") or not entry.data.get("userid"):
        migration_service = LDATAService(
            username,
            entry.data[CONF_PASSWORD],
            entry,
        )
        try:
            authenticated = await hass.async_add_executor_job(
                migration_service.auth_with_credentials
            )
        except (LDATAAuthError, TwoFactorRequired) as ex:
            raise ConfigEntryAuthFailed(
                "Legacy LDATA entry requires reauthentication"
            ) from ex
        except LDATAConnectionError as ex:
            raise ConfigEntryNotReady(
                "Unable to migrate legacy LDATA authentication metadata"
            ) from ex

        if not authenticated:
            raise ConfigEntryAuthFailed(
                "Legacy LDATA credential migration failed"
            )

        migrated_data = dict(entry.data)
        migrated_data["refresh_token"] = migration_service.refresh_token
        migrated_data["userid"] = migration_service.userid
        hass.config_entries.async_update_entry(entry, data=migrated_data)
        _LOGGER.info("Migrated legacy LDATA authentication metadata")

    coordinator = LDATAUpdateCoordinator(
        hass,
        username,
        entry.data[CONF_PASSWORD],
        entry,
    )

    try:
        await coordinator.async_config_entry_first_refresh()
    except Exception:
        # The coordinator's constructor already started websocket/REST/CT
        # background tasks; make sure they're torn down explicitly if first
        # refresh fails, instead of relying solely on HA's own config-entry
        # background-task bookkeeping for a coordinator that never made it
        # into hass.data.
        try:
            await coordinator.async_shutdown()
        except Exception:
            # Keep the refresh error: Home Assistant retries the setup after
            # ConfigEntryNotReady, but not after an error raised here. The
            # on-unload callback of the failed setup runs async_shutdown again.
            _LOGGER.warning(
                "Shutting down the LDATA coordinator after the failed first "
                "refresh failed; retrying once the setup is cleaned up",
                exc_info=True,
            )
        raise

    hass.data[DOMAIN][entry.entry_id] = coordinator

    # Before the platforms register any entity: key them on the Leviton user
    # id rather than the account email (see docstring).
    await _async_migrate_unique_id_prefix(hass, entry, coordinator)

    # Ensure each panel has its own config subentry, and migrate any
    # pre-subentry devices/entities into theirs, before platforms set up —
    # so newly-discovered breakers get the right config_subentry_id from
    # the moment they're created instead of needing a second pass.
    await _async_reconcile_subentries(hass, entry, coordinator)

    # Pre-create panel devices so breaker/CT device_info can link to them
    # via via_device_id (see docstring) before platforms set up entities.
    _async_ensure_panel_devices(hass, entry, coordinator)

    # This line will now only be reached if the first refresh was successful.
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # Platforms have now registered every current entity against its device —
    # safe to remove any device that's left with none (see docstring).
    await _async_purge_orphaned_devices(hass, entry)

    # Clean up the specific leftover-duplicate case from Leviton's 2.2.0
    # breaker id-format change — these stay fully populated (see docstring),
    # so the zero-entities purge above can't catch them.
    await _async_purge_stale_breaker_duplicates(hass, entry, coordinator)

    # Remove breaker devices still keyed by Leviton's serialNumber (before
    # 2.0.9) that hold only entities no platform creates anymore.
    await _async_purge_legacy_breaker_devices(hass, entry, coordinator)

    # Keep sw_version live as Leviton pushes firmware updates — see
    # _sync_device_firmware_versions docstring for why this can't just
    # happen automatically via device_info.
    entry.async_on_unload(
        coordinator.async_add_listener(
            lambda: _sync_device_firmware_versions(hass, entry, coordinator)
        )
    )

    # Reload on options updates. The listener lives on the ConfigEntry, which
    # survives reloads, so it must be removed on unload; otherwise each reload
    # adds another one and a single options change reloads the entry once per
    # earlier setup. HA also calls it on data, title and subentry updates; a
    # persisted token refresh must not drop the WebSocket and make every
    # entity unavailable, and reauth already reloads the entry itself. So
    # reload only when the options differ from the ones this setup runs with,
    # taken after platform setup, which may record import-sensor
    # classifications in the options itself.
    # The live options (what the panel card shows, and how load centers are
    # fed, see display_options.py) are the exception: they only change what the
    # entities publish.
    seen = {"reload": without_display(entry.options), "display": live_values(entry.options)}

    async def _async_entry_updated(hass: HomeAssistant, entry: ConfigEntry) -> None:
        await async_options_changed(
            hass, entry, coordinator, seen, options_update_listener, async_update_sidebar_panel
        )

    entry.async_on_unload(entry.add_update_listener(_async_entry_updated))

    # Register services (only once, not per entry)
    if not hass.services.has_service(DOMAIN, SERVICE_RESET_ENERGY):
        async def handle_reset_energy(call: ServiceCall) -> None:
            """Handle the reset_energy_baseline service call."""
            await _async_reset_energy_baseline(hass, call.data)

        # Admin only, like the other ways to change these sensors' history:
        # a reset rewrites energy totals the Energy dashboard records.
        async_register_admin_service(
            hass,
            DOMAIN,
            SERVICE_RESET_ENERGY,
            handle_reset_energy,
            schema=SERVICE_RESET_ENERGY_SCHEMA,
        )

    if not hass.services.has_service(DOMAIN, SERVICE_RESET_PANEL):
        async def handle_reset_panel_energy(call: ServiceCall) -> None:
            """Handle the reset_panel_energy service call."""
            await _async_reset_panel_energy(hass, call.data[ATTR_DEVICE_ID])

        async_register_admin_service(
            hass,
            DOMAIN,
            SERVICE_RESET_PANEL,
            handle_reset_panel_energy,
            schema=SERVICE_RESET_PANEL_SCHEMA,
        )

    # The panel devices exist now; let the sidebar page (if this entry asks
    # for one) list them.
    await async_update_sidebar_panel(hass)

    # The card's resource is added once per run (see async_setup) and taken
    # out with the last entry (async_remove_entry); an entry added after that
    # puts it back. During startup, async_setup's own call does it.
    if hass.state == CoreState.running:
        await _async_register_frontend(hass)

    return True

async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    # Unload platforms first. Only tear down the coordinator's websocket/REST
    # tasks (and drop it from hass.data) once we know the unload actually
    # succeeded — if it fails, entities remain loaded and need a live
    # coordinator to keep updating, not a shut-down one.
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)

    if unload_ok:
        coordinator = hass.data[DOMAIN].pop(entry.entry_id, None)
        if coordinator:
            try:
                await coordinator.async_shutdown()
            except Exception:
                # The unload itself succeeded. Raising here would make Home
                # Assistant mark it failed and skip the on-unload callbacks,
                # including the one that runs async_shutdown again (and
                # retries the ledger write).
                _LOGGER.warning(
                    "Shutting down the LDATA coordinator failed; retrying "
                    "after the unload",
                    exc_info=True,
                )

        # The services are registered by whichever entry sets up first and
        # serve every entry; remove them once no LDATA entry is loaded. The
        # next setup registers them again.
        if not any(
            isinstance(coord, LDATAUpdateCoordinator)
            for coord in hass.data[DOMAIN].values()
        ):
            for service in (SERVICE_RESET_ENERGY, SERVICE_RESET_PANEL):
                hass.services.async_remove(DOMAIN, service)

        # A reload leaves the sidebar item alone; a disabled entry, or an
        # option that was just turned off, drops out of it here.
        await async_update_sidebar_panel(hass)

    return unload_ok


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Drop a deleted entry from the sidebar panel, the card with the last one, and its energy ledger."""
    await Store(hass, ENERGY_STORE_VERSION, energy_store_key(entry.entry_id)).async_remove()
    await async_update_sidebar_panel(hass, removed_entry_id=entry.entry_id)
    # Newer cores take the entry off their list before calling this, older
    # ones after.
    if not any(
        other.entry_id != entry.entry_id
        for other in hass.config_entries.async_entries(DOMAIN)
    ):
        await _async_unregister_frontend(hass)

async def options_update_listener(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Handle options update."""
    # This is the recommended way to handle options updates.
    await hass.config_entries.async_reload(entry.entry_id)