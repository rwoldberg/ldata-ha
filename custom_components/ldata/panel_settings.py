"""A load center's own settings, saved from the panel card's settings sheet.

What feeds a load center (a breaker in another one, and its size), and its
type and load capacity, are integration options (see sub_panels.py), kept for
the whole account and edited in the Configure form. The settings sheet edits
the same options for the one load center its card shows, so a sidebar page or
a dashboard needs no visit to Configure. Both go through the form's own
sections (config_flow.py), so a choice means the same in either, and the
refusals are the form's: a load center can't feed one that feeds it, and a
breaker feeds one load center.

They only change what entities publish, so saving them does not reload the
entry (see display_options.py). Administrators only.
"""
from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from .config_flow import _MainBreakerSection, _SubPanelSection
from .const import DOMAIN
from .sub_panels import (
    MAIN_BREAKERS,
    PANEL_SUB,
    PANEL_TYPES,
    SUB_PANELS,
    looped,
    shared,
)

GET = "ldata/panel_settings"
SAVE = "ldata/panel_settings_save"

ERR_LOOP = "sub_panel_loop"
ERR_SAME_BREAKER = "sub_panel_same_breaker"
ERR_CHOICE = "invalid_choice"

# A size in amps, or None to take it away.
_SIZE = vol.Any(None, vol.All(vol.Coerce(float), vol.Range(min=1, max=1200)))


def sections(hass: HomeAssistant, entry: Any) -> tuple[_SubPanelSection, _MainBreakerSection]:
    """Return the options form's two sections as they stand for this entry."""
    coordinator = hass.data.get(DOMAIN, {}).get(entry.entry_id)
    return _SubPanelSection(coordinator, entry, entry.options), _MainBreakerSection(coordinator, entry.options)


def view(subs: _SubPanelSection, mains: _MainBreakerSection, panel_id: str) -> dict[str, Any] | None:
    """Return one load center's settings and what its feeder can be, or None if it isn't one."""
    if panel_id not in mains.fields.values():
        return None
    fed = None
    if panel_id in subs.fields.values():
        fed = {
            "choices": [{"value": option["value"], "label": option["label"]} for option in subs.offered_for(panel_id)],
            "value": subs.value_of(panel_id),
            "rating": subs.stored_ratings.get(panel_id),
        }
    return {
        "panel_id": panel_id,
        "type": mains.stored_types.get(panel_id, PANEL_SUB),
        "rating": mains.stored_ratings.get(panel_id),
        "fed": fed,
    }


def apply(
    subs: _SubPanelSection, mains: _MainBreakerSection, panel_id: str, changes: dict[str, Any]
) -> tuple[dict[str, Any], str | None]:
    """Return the options to change for these changes to one load center, or why they can't be.

    changes may have type, rating (its load capacity), fed (the form's choice
    of what feeds it) and fed_rating (that breaker's size); a rating of None
    takes the size away. Every other load center is kept as it is.
    """
    update: dict[str, Any] = {}
    if "type" in changes or "rating" in changes:
        chosen: dict[str, Any] = {}
        for field, other in mains.fields.items():
            kind = mains.stored_types.get(other, PANEL_SUB)
            size = mains.stored_ratings.get(other)
            if other == panel_id:
                kind = changes.get("type", kind)
                size = changes["rating"] if "rating" in changes else size
            chosen[field] = kind
            chosen[f"{field} (Amps)"] = size
        update[MAIN_BREAKERS] = mains.read(chosen)

    if "fed" in changes or "fed_rating" in changes:
        if panel_id not in subs.fields.values():
            return {}, ERR_CHOICE
        chosen = {}
        for field, other in subs.fields.items():
            value = subs.value_of(other)
            size = subs.stored_ratings.get(other)
            if other == panel_id:
                if "fed" in changes:
                    value = changes["fed"]
                    if value not in {option["value"] for option in subs.offered_for(other)}:
                        return {}, ERR_CHOICE
                size = changes["fed_rating"] if "fed_rating" in changes else size
            chosen[field] = value
            if f"{field} (Amps)" in subs.rating_fields:
                chosen[f"{field} (Amps)"] = size
        feeds = subs.read(chosen)
        sizes = subs.read_ratings(chosen, feeds)
        if looped(feeds):
            return {}, ERR_LOOP
        if shared(feeds):
            return {}, ERR_SAME_BREAKER
        update[SUB_PANELS] = subs.options_value(feeds, sizes)
    return update, None


def _panel_of(hass: HomeAssistant, device_id: str) -> tuple[Any, str] | None:
    """Return the entry and the load center id of a device, if it is one of ours."""
    device = dr.async_get(hass).async_get(device_id)
    if device is None:
        return None
    panel_ids = [ident[1] for ident in device.identifiers if len(ident) == 2 and ident[0] == DOMAIN]
    entry = next(
        (candidate for candidate in hass.config_entries.async_entries(DOMAIN) if candidate.entry_id == device.config_entry_id),
        None,
    )
    if entry is None or not panel_ids:
        return None
    return entry, str(panel_ids[0])


def async_register_websocket(hass: HomeAssistant) -> None:
    """Register the ldata/panel_settings commands."""
    websocket_api.async_register_command(hass, _handle_get)
    websocket_api.async_register_command(hass, _handle_save)


@websocket_api.websocket_command({vol.Required("type"): GET, vol.Required("device_id"): str})
@websocket_api.require_admin
@websocket_api.async_response
async def _handle_get(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    """Send a load center's settings."""
    found = _panel_of(hass, msg["device_id"])
    result = view(*sections(hass, found[0]), found[1]) if found else None
    if result is None:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, "No LDATA load center with that device id")
        return
    connection.send_result(msg["id"], result)


@websocket_api.websocket_command(
    {
        vol.Required("type"): SAVE,
        vol.Required("device_id"): str,
        vol.Required("changes"): vol.Schema(
            {
                vol.Optional("type"): vol.In(PANEL_TYPES),
                vol.Optional("rating"): _SIZE,
                vol.Optional("fed"): str,
                vol.Optional("fed_rating"): _SIZE,
            }
        ),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def _handle_save(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    """Save changes to one load center's settings and send the settings after them."""
    found = _panel_of(hass, msg["device_id"])
    if found is None or view(*sections(hass, found[0]), found[1]) is None:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, "No LDATA load center with that device id")
        return
    entry, panel_id = found
    update, error = apply(*sections(hass, entry), panel_id, msg["changes"])
    if error is not None:
        connection.send_error(msg["id"], error, error)
        return
    if update:
        hass.config_entries.async_update_entry(entry, options={**entry.options, **update})
    connection.send_result(msg["id"], view(*sections(hass, entry), panel_id))

