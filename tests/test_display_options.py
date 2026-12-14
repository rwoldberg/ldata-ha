"""The panel card's display options: the Panel load setting, how it is published, saved and when it reloads."""

from __future__ import annotations

import contextlib
from types import MappingProxyType, SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import voluptuous as vol
from homeassistant import loader
from homeassistant.config_entries import SOURCE_USER, ConfigEntry
from homeassistant.exceptions import Unauthorized
from homeassistant.helpers import device_registry as dr
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_test_home_assistant

from custom_components.ldata import display_options as display
from custom_components.ldata.binary_sensor import LdataCloudConnectedSensor
from custom_components.ldata.config_flow import OptionsFlow
from custom_components.ldata.const import DOMAIN, PANEL_LOAD, PANEL_LOAD_GRID, PANEL_LOAD_MONITORED


# ── The option values ──────────────────────────────────────────────────


def test_the_default_is_the_breakers_sum() -> None:
    assert display.display_values({}) == {PANEL_LOAD: PANEL_LOAD_MONITORED}


def test_a_stored_value_is_used_and_a_bad_one_is_the_default() -> None:
    assert display.display_values({PANEL_LOAD: PANEL_LOAD_GRID}) == {PANEL_LOAD: PANEL_LOAD_GRID}
    for junk in ("bogus", None, 3, ["grid"]):
        assert display.display_values({PANEL_LOAD: junk}) == {PANEL_LOAD: PANEL_LOAD_MONITORED}


def test_the_options_that_reload_leave_the_display_ones_out() -> None:
    assert display.without_display({PANEL_LOAD: "grid", "three_phase": True}) == {"three_phase": True}
    assert display.without_display({"sub_panels": {}, "main_breakers": {}, "three_phase": True}) == {"three_phase": True}


# ── What the card reads ────────────────────────────────────────────────


def _cloud(options: dict | None) -> dict:
    panel = {"id": "main", "name": "Main Panel", "connected": True, "serialNumber": "main"}
    coordinator = MagicMock()
    coordinator.config_entry = SimpleNamespace(options=options) if options is not None else None
    coordinator.data = {"panels": [panel], "breakers": {}}
    return LdataCloudConnectedSensor(coordinator, panel).extra_state_attributes


def test_the_cloud_entity_publishes_the_setting() -> None:
    assert _cloud({})[PANEL_LOAD] == PANEL_LOAD_MONITORED
    assert _cloud({PANEL_LOAD: PANEL_LOAD_GRID})[PANEL_LOAD] == PANEL_LOAD_GRID


def test_an_entity_without_an_entry_publishes_the_default() -> None:
    assert _cloud(None)[PANEL_LOAD] == PANEL_LOAD_MONITORED


# ── The Configure form ─────────────────────────────────────────────────


def _entry(options: dict) -> ConfigEntry:
    return ConfigEntry(
        data={"username": "user@example.com", "password": "secret"},
        discovery_keys=MappingProxyType({}),
        domain=DOMAIN,
        minor_version=1,
        options=options,
        source=SOURCE_USER,
        subentries_data=None,
        title="Leviton LDATA (Home)",
        unique_id="user@example.com",
        version=1,
    )


def _flow(entry: ConfigEntry) -> OptionsFlow:
    hass = MagicMock()
    hass.data = {}
    hass.config_entries.async_get_known_entry.side_effect = lambda entry_id: entry if entry_id == entry.entry_id else None
    flow = OptionsFlow(entry)
    flow.hass = hass
    flow.handler = entry.entry_id
    return flow


@pytest.mark.asyncio
async def test_the_form_offers_the_setting_with_its_current_value() -> None:
    form = await _flow(_entry({PANEL_LOAD: PANEL_LOAD_GRID})).async_step_init()
    marker = next(m for m in form["data_schema"].schema if str(m) == PANEL_LOAD)
    assert marker.default() == PANEL_LOAD_GRID
    validated = form["data_schema"]({})
    assert validated[PANEL_LOAD] == PANEL_LOAD_GRID


@pytest.mark.asyncio
async def test_the_form_saves_the_setting_and_refuses_a_bad_one() -> None:
    entry = _entry({})
    flow = _flow(entry)
    form = await flow.async_step_init()
    saved = await flow.async_step_init(form["data_schema"]({PANEL_LOAD: PANEL_LOAD_GRID}))
    assert saved["data"][PANEL_LOAD] == PANEL_LOAD_GRID
    with pytest.raises(vol.Invalid):
        form["data_schema"]({PANEL_LOAD: "bogus"})


# ── When a change reloads ──────────────────────────────────────────────


def _setup(options: dict) -> dict:
    return {"reload": display.without_display(options), "display": display.live_values(options)}


async def _changed(old: dict, new: dict):
    seen = _setup(old)
    hass = MagicMock()
    coordinator = MagicMock()
    reload = AsyncMock()
    await display.async_options_changed(hass, SimpleNamespace(options=new), coordinator, seen, reload)
    return reload, coordinator, seen


@pytest.mark.asyncio
async def test_a_display_change_alone_does_not_reload_and_updates_the_entities() -> None:
    reload, coordinator, seen = await _changed({}, {PANEL_LOAD: PANEL_LOAD_GRID})
    reload.assert_not_awaited()
    coordinator.async_update_listeners.assert_called_once_with()
    assert seen["display"] == display.live_values({PANEL_LOAD: PANEL_LOAD_GRID})


@pytest.mark.asyncio
async def test_any_other_change_reloads() -> None:
    reload, coordinator, _seen = await _changed({"three_phase": False}, {"three_phase": True})
    reload.assert_awaited_once()
    coordinator.async_update_listeners.assert_not_called()


@pytest.mark.asyncio
async def test_a_display_change_with_another_one_reloads_once() -> None:
    reload, coordinator, _seen = await _changed({}, {PANEL_LOAD: PANEL_LOAD_GRID, "three_phase": True})
    reload.assert_awaited_once()
    coordinator.async_update_listeners.assert_not_called()


@pytest.mark.asyncio
async def test_an_update_that_changes_nothing_does_neither() -> None:
    reload, coordinator, _seen = await _changed({PANEL_LOAD: PANEL_LOAD_GRID}, {PANEL_LOAD: PANEL_LOAD_GRID})
    reload.assert_not_awaited()
    coordinator.async_update_listeners.assert_not_called()


@pytest.mark.asyncio
async def test_feeds_and_capacities_do_not_reload_either_and_refresh_the_sidebar() -> None:
    for key, value in (
        ("sub_panels", {"b": {"panel": "a", "position": 4}}),
        ("main_breakers", {"a": {"rating": 200, "type": "main"}}),
    ):
        seen = _setup({})
        coordinator, reload, refresh = MagicMock(), AsyncMock(), AsyncMock()
        hass = MagicMock()
        await display.async_options_changed(hass, SimpleNamespace(options={key: value}), coordinator, seen, reload, refresh)
        reload.assert_not_awaited()
        coordinator.async_update_listeners.assert_called_once_with()
        refresh.assert_awaited_once_with(hass)


@pytest.mark.asyncio
async def test_the_sidebar_is_not_refreshed_for_a_change_it_does_not_show() -> None:
    seen = _setup({})
    refresh = AsyncMock()
    await display.async_options_changed(
        MagicMock(), SimpleNamespace(options={"three_phase": True}), MagicMock(), seen, AsyncMock(), refresh
    )
    refresh.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_same_display_value_twice_updates_once() -> None:
    seen = _setup({})
    coordinator = MagicMock()
    reload = AsyncMock()
    entry = SimpleNamespace(options={PANEL_LOAD: PANEL_LOAD_GRID})
    for _ in range(2):
        await display.async_options_changed(MagicMock(), entry, coordinator, seen, reload)
    assert coordinator.async_update_listeners.call_count == 1


# ── Saving it from the card ────────────────────────────────────────────


@contextlib.asynccontextmanager
async def _home_assistant():
    async with async_test_home_assistant() as hass:
        hass.data.pop(loader.DATA_CUSTOM_COMPONENTS, None)
        try:
            yield hass
        finally:
            await hass.async_stop(force=True)


def _panel(hass, options: dict | None = None):
    entry = MockConfigEntry(domain=DOMAIN, data={"username": "u", "password": "p"}, options=options or {})
    entry.add_to_hass(hass)
    device = dr.async_get(hass).async_get_or_create(config_entry_id=entry.entry_id, identifiers={(DOMAIN, "main")}, name="Main")
    return entry, device


async def _call(hass, device_id: str, options: dict, *, admin: bool = True) -> MagicMock:
    connection = MagicMock()
    connection.user = SimpleNamespace(is_admin=admin)
    connection.context.return_value = None
    display._handle_display_options(hass, connection, {"id": 7, "type": display.COMMAND, "device_id": device_id, "options": options})
    await hass.async_block_till_done()
    return connection


@pytest.mark.asyncio
async def test_an_admin_saves_the_setting_on_the_panels_entry() -> None:
    async with _home_assistant() as hass:
        entry, device = _panel(hass)
        connection = await _call(hass, device.id, {PANEL_LOAD: PANEL_LOAD_GRID})
        assert entry.options[PANEL_LOAD] == PANEL_LOAD_GRID
        connection.send_result.assert_called_once_with(7, {PANEL_LOAD: PANEL_LOAD_GRID})


@pytest.mark.asyncio
async def test_saving_keeps_the_other_options() -> None:
    async with _home_assistant() as hass:
        entry, device = _panel(hass, {"three_phase": True, "log_fields": "x"})
        await _call(hass, device.id, {PANEL_LOAD: PANEL_LOAD_GRID})
        assert entry.options == {"three_phase": True, "log_fields": "x", PANEL_LOAD: PANEL_LOAD_GRID}


@pytest.mark.asyncio
async def test_someone_who_is_not_an_admin_changes_nothing() -> None:
    async with _home_assistant() as hass:
        entry, device = _panel(hass)
        with pytest.raises(Unauthorized):
            await _call(hass, device.id, {PANEL_LOAD: PANEL_LOAD_GRID}, admin=False)
        assert PANEL_LOAD not in entry.options


@pytest.mark.asyncio
async def test_a_device_that_is_not_a_load_center_is_not_found() -> None:
    async with _home_assistant() as hass:
        entry, _device = _panel(hass)
        connection = await _call(hass, "no-such-device", {PANEL_LOAD: PANEL_LOAD_GRID})
        assert PANEL_LOAD not in entry.options
        assert connection.send_error.call_args.args[1] == "not_found"


@pytest.mark.asyncio
async def test_a_device_of_another_integration_is_not_found() -> None:
    async with _home_assistant() as hass:
        _panel(hass)
        other = MockConfigEntry(domain="other", data={})
        other.add_to_hass(hass)
        device = dr.async_get(hass).async_get_or_create(config_entry_id=other.entry_id, identifiers={("other", "x")})
        connection = await _call(hass, device.id, {PANEL_LOAD: PANEL_LOAD_GRID})
        assert connection.send_error.call_args.args[1] == "not_found"


def test_the_command_refuses_a_value_that_is_not_a_choice() -> None:
    schema = display._handle_display_options._ws_schema
    schema({"id": 1, "type": display.COMMAND, "device_id": "d", "options": {PANEL_LOAD: PANEL_LOAD_GRID}})
    schema({"id": 1, "type": display.COMMAND, "device_id": "d", "options": {}})
    for bad in ({PANEL_LOAD: "bogus"}, {"three_phase": True}):
        with pytest.raises(vol.Invalid):
            schema({"id": 1, "type": display.COMMAND, "device_id": "d", "options": bad})


# ── The entry's update listener ────────────────────────────────────────


def test_the_entry_listener_goes_through_the_display_rule() -> None:
    """async_setup_entry keeps its listener in a closure, so its wiring is read from the source."""
    from pathlib import Path

    source = (Path(display.__file__).parent / "__init__.py").read_text(encoding="utf-8")
    assert 'seen = {"reload": without_display(entry.options), "display": live_values(entry.options)}' in source
    assert "hass, entry, coordinator, seen, options_update_listener, async_update_sidebar_panel" in source
    assert "async_register_websocket(hass)" in source
