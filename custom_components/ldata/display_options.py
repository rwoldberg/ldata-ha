"""Display options: settings for how the panel card draws a load center.

They are integration options, so the card on a dashboard, in a sub-panel
dialog and on the sidebar page (which has no YAML of its own) all follow the
same setting, and they are in the integration's Configure form like the rest.
They change what the card shows, not what the integration does, so a change
to them alone does not reload the entry: the panel's Cloud Connected entity
publishes them as attributes, and the card's settings sheet saves them here
with the ldata/display_options command (administrators only).
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import voluptuous as vol
from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from .const import (
    DOMAIN,
    PANEL_LOAD,
    PANEL_LOAD_DEFAULT,
    PANEL_LOAD_LABELS,
)
from .panel_settings import async_register_websocket as _async_register_panel_settings
from .sub_panels import MAIN_BREAKERS, SUB_PANELS

# The option keys that are display options, with the values each may have.
DISPLAY_OPTIONS: dict[str, tuple[str, ...]] = {PANEL_LOAD: tuple(PANEL_LOAD_LABELS)}
DEFAULTS: dict[str, str] = {PANEL_LOAD: PANEL_LOAD_DEFAULT}

COMMAND = "ldata/display_options"


def display_values(options: Mapping[str, Any]) -> dict[str, str]:
    """Return the display options as set, a value that is not valid as the default."""
    shown: dict[str, str] = {}
    for key, allowed in DISPLAY_OPTIONS.items():
        value = options.get(key, DEFAULTS[key])
        shown[key] = value if value in allowed else DEFAULTS[key]
    return shown


# The options that only change what entities publish: the display options,
# and the ones that say how load centers are fed and what they can carry (see
# sub_panels.py), which the Cloud Connected entity passes on to the card.
LIVE_OPTIONS = (*DISPLAY_OPTIONS, SUB_PANELS, MAIN_BREAKERS)


def live_values(options: Mapping[str, Any]) -> dict[str, Any]:
    """Return the options that do not reload the entry, as they are set."""
    return {
        **display_values(options),
        SUB_PANELS: options.get(SUB_PANELS),
        MAIN_BREAKERS: options.get(MAIN_BREAKERS),
    }


def without_display(options: Mapping[str, Any]) -> dict[str, Any]:
    """Return the options that reload the entry when they change: all but the live ones."""
    return {key: value for key, value in options.items() if key not in LIVE_OPTIONS}


async def async_options_changed(
    hass: HomeAssistant,
    entry: Any,
    coordinator: Any,
    seen: dict[str, Any],
    reload: Callable[[HomeAssistant, Any], Awaitable[None]],
    refresh: Callable[[HomeAssistant], Awaitable[None]] | None = None,
) -> None:
    """React to a change of an entry's options.

    Anything but a live option reloads the entry. A live option only changes
    what the Cloud Connected entity publishes (and, for how load centers are
    fed, how the sidebar page orders them), so the entities are told to write
    their state again and refresh, if given, brings the sidebar up to date.
    seen is what this setup runs with: {"reload": the options without the
    live ones, "display": the live ones}.
    """
    if without_display(entry.options) != seen["reload"]:
        await reload(hass, entry)
        return
    shown = live_values(entry.options)
    if shown != seen["display"]:
        seen["display"] = shown
        if coordinator is not None:
            coordinator.async_update_listeners()
        if refresh is not None:
            await refresh(hass)


def async_register_websocket(hass: HomeAssistant) -> None:
    """Register the ldata/display_options and ldata/panel_settings commands (once)."""
    websocket_api.async_register_command(hass, _handle_display_options)
    _async_register_panel_settings(hass)


@websocket_api.websocket_command(
    {
        vol.Required("type"): COMMAND,
        vol.Required("device_id"): str,
        vol.Required("options"): vol.Schema(
            {vol.Optional(key): vol.In(allowed) for key, allowed in DISPLAY_OPTIONS.items()}
        ),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def _handle_display_options(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    """Save display options for the config entry of a load center's device."""
    device = dr.async_get(hass).async_get(msg["device_id"])
    entry = next(
        (
            candidate
            for candidate in hass.config_entries.async_entries(DOMAIN)
            if device is not None and candidate.entry_id == device.config_entry_id
        ),
        None,
    )
    if entry is None:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, "No LDATA load center with that device id")
        return
    if msg["options"]:
        hass.config_entries.async_update_entry(entry, options={**entry.options, **msg["options"]})
    connection.send_result(msg["id"], display_values(entry.options))
