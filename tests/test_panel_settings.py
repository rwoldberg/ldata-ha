"""The settings sheet's load center settings: type, capacity and what feeds it, saved without a reload."""

from __future__ import annotations

import contextlib
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import voluptuous as vol
from homeassistant import loader
from homeassistant.exceptions import Unauthorized
from homeassistant.helpers import device_registry as dr
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_test_home_assistant

from custom_components.ldata import panel_settings as ps
from custom_components.ldata.config_flow import _MainBreakerSection, _SubPanelSection
from custom_components.ldata.const import DOMAIN

# Three load centers: "main" with a 2-pole breaker at 2/4 and one at 6, "garage" and "shed".
DATA = {
    "panels": [
        {"id": "main", "name": "Main", "dumb_breakers": []},
        {"id": "garage", "name": "Garage", "dumb_breakers": []},
        {"id": "shed", "name": "Shed", "dumb_breakers": []},
    ],
    "breakers": {
        "b2": {"panel_id": "main", "position": 2, "name": "Garage feed", "rating": 60, "poles": 2},
        "b4": {"panel_id": "main", "position": 6, "name": "Shed feed", "rating": 30, "poles": 1},
        "g1": {"panel_id": "garage", "position": 1, "name": "Pump", "rating": 20, "poles": 1},
    },
}


def _sections(options: dict | None = None):
    options = options or {}
    coordinator = SimpleNamespace(data=DATA)
    entry = SimpleNamespace(options=options, subentries={})
    return _SubPanelSection(coordinator, entry, options), _MainBreakerSection(coordinator, options)


def _apply(options: dict, panel: str, changes: dict):
    subs, mains = _sections(options)
    return ps.apply(subs, mains, panel, changes)


# ── What the sheet shows ───────────────────────────────────────────────


def test_the_view_has_the_type_capacity_and_feeder_choices() -> None:
    subs, mains = _sections({"main_breakers": {"garage": {"rating": 100, "type": "sub"}}})
    view = ps.view(subs, mains, "garage")
    assert view["panel_id"] == "garage"
    assert view["type"] == "sub"
    assert view["rating"] == 100
    values = [choice["value"] for choice in view["fed"]["choices"]]
    assert values[0] == "none"
    assert "main|2" in values and "main|6" in values
    assert "garage|1" not in values  # never its own breakers
    assert view["fed"]["value"] == "none"


def test_a_load_center_is_a_sub_panel_without_a_stored_type() -> None:
    subs, mains = _sections()
    view = ps.view(subs, mains, "main")
    assert view["type"] == "sub" and view["rating"] is None


def test_a_stored_rating_without_a_type_is_a_main_panel() -> None:
    subs, mains = _sections({"main_breakers": {"main": 200}})
    assert ps.view(subs, mains, "main")["type"] == "main"


def test_the_view_shows_what_feeds_the_load_center_and_its_size() -> None:
    subs, mains = _sections({"sub_panels": {"garage": {"panel": "main", "position": 2, "rating": 50}}})
    fed = ps.view(subs, mains, "garage")["fed"]
    assert fed["value"] == "main|2"
    assert fed["rating"] == 50


def test_a_load_center_leviton_does_not_report_has_no_view() -> None:
    subs, mains = _sections()
    assert ps.view(subs, mains, "nowhere") is None


def test_one_load_center_alone_is_not_asked_what_feeds_it() -> None:
    coordinator = SimpleNamespace(data={"panels": [DATA["panels"][0]], "breakers": {}})
    entry = SimpleNamespace(options={}, subentries={})
    view = ps.view(_SubPanelSection(coordinator, entry, {}), _MainBreakerSection(coordinator, {}), "main")
    assert view["fed"] is None


# ── What a change does ─────────────────────────────────────────────────


def test_a_type_and_capacity_become_the_main_breakers_option() -> None:
    update, error = _apply({}, "main", {"type": "main", "rating": 200})
    assert error is None
    assert update == {"main_breakers": {"main": {"rating": 200, "type": "main"}}}


def test_the_other_load_centers_keep_what_they_had() -> None:
    options = {"main_breakers": {"main": {"rating": 200, "type": "main"}, "garage": {"rating": 100, "type": "sub"}}}
    update, _error = _apply(options, "garage", {"rating": 60})
    assert update["main_breakers"] == {"main": {"rating": 200, "type": "main"}, "garage": {"rating": 60, "type": "sub"}}


def test_an_empty_capacity_takes_it_away() -> None:
    options = {"main_breakers": {"main": {"rating": 200, "type": "main"}}}
    update, _error = _apply(options, "main", {"rating": None})
    assert update["main_breakers"] == {"main": {"type": "main"}}


def test_a_sub_panel_without_a_capacity_is_not_stored() -> None:
    options = {"main_breakers": {"main": {"rating": 200, "type": "main"}}}
    update, _error = _apply(options, "main", {"type": "sub", "rating": None})
    assert update["main_breakers"] == {}


def test_a_type_change_keeps_the_capacity() -> None:
    options = {"main_breakers": {"main": {"rating": 200, "type": "main"}}}
    update, _error = _apply(options, "main", {"type": "main_hidden"})
    assert update["main_breakers"] == {"main": {"rating": 200, "type": "main_hidden"}}


def test_a_feed_is_stored_with_its_size() -> None:
    update, error = _apply({}, "garage", {"fed": "main|2", "fed_rating": 50})
    assert error is None
    assert update == {"sub_panels": {"garage": {"panel": "main", "position": 2, "rating": 50}}}


def test_a_feed_without_a_size_is_stored_without_one() -> None:
    update, _error = _apply({}, "garage", {"fed": "main|2"})
    assert update == {"sub_panels": {"garage": {"panel": "main", "position": 2}}}


def test_the_size_alone_is_kept_with_the_feed() -> None:
    options = {"sub_panels": {"garage": {"panel": "main", "position": 2}}}
    update, _error = _apply(options, "garage", {"fed_rating": 45})
    assert update == {"sub_panels": {"garage": {"panel": "main", "position": 2, "rating": 45}}}


def test_taking_the_feed_off_drops_its_size() -> None:
    options = {"sub_panels": {"garage": {"panel": "main", "position": 2, "rating": 50}}}
    update, _error = _apply(options, "garage", {"fed": "none"})
    assert update == {"sub_panels": {}}


def test_the_other_feeds_are_kept() -> None:
    options = {"sub_panels": {"shed": {"panel": "main", "position": 6, "rating": 30}}}
    update, _error = _apply(options, "garage", {"fed": "main|2"})
    assert update["sub_panels"] == {
        "shed": {"panel": "main", "position": 6, "rating": 30},
        "garage": {"panel": "main", "position": 2},
    }


def test_a_circle_of_feeds_is_refused() -> None:
    options = {"sub_panels": {"main": {"panel": "garage", "position": 1}}}
    update, error = _apply(options, "garage", {"fed": "main|2"})
    assert (update, error) == ({}, ps.ERR_LOOP)


def test_a_breaker_that_already_feeds_another_is_refused() -> None:
    options = {"sub_panels": {"shed": {"panel": "main", "position": 2}}}
    update, error = _apply(options, "garage", {"fed": "main|2"})
    assert (update, error) == ({}, ps.ERR_SAME_BREAKER)


def test_a_choice_that_was_not_offered_is_refused() -> None:
    for bad in ("garage|1", "main|99", "bogus"):
        assert _apply({}, "garage", {"fed": bad}) == ({}, ps.ERR_CHOICE)


def test_a_feed_for_a_load_center_that_is_not_asked_is_refused() -> None:
    coordinator = SimpleNamespace(data={"panels": [DATA["panels"][0]], "breakers": {}})
    entry = SimpleNamespace(options={}, subentries={})
    update, error = ps.apply(
        _SubPanelSection(coordinator, entry, {}), _MainBreakerSection(coordinator, {}), "main", {"fed": "none"}
    )
    assert (update, error) == ({}, ps.ERR_CHOICE)


def test_a_change_to_one_part_leaves_the_other_option_out() -> None:
    update, _error = _apply({}, "main", {"type": "main"})
    assert "sub_panels" not in update
    update, _error = _apply({}, "garage", {"fed": "main|2"})
    assert "main_breakers" not in update


def test_it_stores_what_the_options_form_would() -> None:
    """The sheet and the form agree: the same choices make the same options."""
    subs, mains = _sections({})
    chosen = {"Garage": "main|2", "Garage (Amps)": 50, "Main": "sub", "Shed": "sub"}
    feeds = subs.read(chosen)
    from_form = subs.options_value(feeds, subs.read_ratings(chosen, feeds))
    update, _error = _apply({}, "garage", {"fed": "main|2", "fed_rating": 50})
    assert update["sub_panels"] == from_form


# ── The commands ───────────────────────────────────────────────────────


@contextlib.asynccontextmanager
async def _home_assistant():
    async with async_test_home_assistant() as hass:
        hass.data.pop(loader.DATA_CUSTOM_COMPONENTS, None)
        try:
            yield hass
        finally:
            await hass.async_stop(force=True)


def _loaded(hass, options: dict | None = None):
    entry = MockConfigEntry(domain=DOMAIN, data={"username": "u", "password": "p"}, options=options or {})
    entry.add_to_hass(hass)
    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = SimpleNamespace(data=DATA)
    registry = dr.async_get(hass)
    devices = {
        panel_id: registry.async_get_or_create(config_entry_id=entry.entry_id, identifiers={(DOMAIN, panel_id)}, name=panel_id)
        for panel_id in ("main", "garage", "shed")
    }
    return entry, devices


async def _run(handler, hass, message: dict, *, admin: bool = True) -> MagicMock:
    connection = MagicMock()
    connection.user = SimpleNamespace(is_admin=admin)
    connection.context.return_value = None
    handler(hass, connection, {"id": 9, **message})
    await hass.async_block_till_done()
    return connection


async def _get(hass, device_id, **kw):
    return await _run(ps._handle_get, hass, {"type": ps.GET, "device_id": device_id}, **kw)


async def _save(hass, device_id, changes, **kw):
    return await _run(ps._handle_save, hass, {"type": ps.SAVE, "device_id": device_id, "changes": changes}, **kw)


@pytest.mark.asyncio
async def test_an_admin_reads_a_load_centers_settings() -> None:
    async with _home_assistant() as hass:
        _entry, devices = _loaded(hass, {"main_breakers": {"main": {"rating": 200, "type": "main"}}})
        connection = await _get(hass, devices["main"].id)
        result = connection.send_result.call_args.args[1]
        assert result["panel_id"] == "main" and result["type"] == "main" and result["rating"] == 200


@pytest.mark.asyncio
async def test_saving_changes_the_options_and_answers_with_the_new_settings() -> None:
    async with _home_assistant() as hass:
        entry, devices = _loaded(hass, {"three_phase": True})
        connection = await _save(hass, devices["garage"].id, {"fed": "main|2", "fed_rating": 50})
        assert entry.options["sub_panels"] == {"garage": {"panel": "main", "position": 2, "rating": 50}}
        assert entry.options["three_phase"] is True
        result = connection.send_result.call_args.args[1]
        assert result["fed"]["value"] == "main|2" and result["fed"]["rating"] == 50


@pytest.mark.asyncio
async def test_a_save_that_changes_nothing_leaves_the_options_alone() -> None:
    async with _home_assistant() as hass:
        entry, devices = _loaded(hass, {"three_phase": True})
        before = dict(entry.options)
        await _save(hass, devices["main"].id, {})
        assert dict(entry.options) == before


@pytest.mark.asyncio
async def test_a_refused_change_is_an_error_and_changes_nothing() -> None:
    async with _home_assistant() as hass:
        entry, devices = _loaded(hass, {"sub_panels": {"main": {"panel": "garage", "position": 1}}})
        before = dict(entry.options)
        connection = await _save(hass, devices["garage"].id, {"fed": "main|2"})
        assert connection.send_error.call_args.args[1] == ps.ERR_LOOP
        assert dict(entry.options) == before


@pytest.mark.asyncio
async def test_someone_who_is_not_an_admin_can_neither_read_nor_save() -> None:
    async with _home_assistant() as hass:
        entry, devices = _loaded(hass)
        with pytest.raises(Unauthorized):
            await _get(hass, devices["main"].id, admin=False)
        with pytest.raises(Unauthorized):
            await _save(hass, devices["main"].id, {"type": "main"}, admin=False)
        assert "main_breakers" not in entry.options


@pytest.mark.asyncio
async def test_a_device_that_is_not_a_load_center_is_not_found() -> None:
    async with _home_assistant() as hass:
        entry, _devices = _loaded(hass)
        for call in (_get(hass, "nope"), _save(hass, "nope", {"type": "main"})):
            assert (await call).send_error.call_args.args[1] == "not_found"
        assert "main_breakers" not in entry.options


@pytest.mark.asyncio
async def test_a_device_of_another_integration_is_not_found() -> None:
    async with _home_assistant() as hass:
        _loaded(hass)
        other = MockConfigEntry(domain="other", data={})
        other.add_to_hass(hass)
        device = dr.async_get(hass).async_get_or_create(config_entry_id=other.entry_id, identifiers={("other", "main")})
        assert (await _get(hass, device.id)).send_error.call_args.args[1] == "not_found"


@pytest.mark.asyncio
async def test_an_entry_that_is_not_loaded_is_not_found() -> None:
    async with _home_assistant() as hass:
        entry = MockConfigEntry(domain=DOMAIN, data={})
        entry.add_to_hass(hass)
        device = dr.async_get(hass).async_get_or_create(config_entry_id=entry.entry_id, identifiers={(DOMAIN, "main")})
        assert (await _save(hass, device.id, {"type": "main"})).send_error.call_args.args[1] == "not_found"
        assert "main_breakers" not in entry.options


def test_the_commands_take_only_what_the_sheet_sends() -> None:
    schema = ps._handle_save._ws_schema
    base = {"id": 1, "type": ps.SAVE, "device_id": "d"}
    schema({**base, "changes": {"type": "main", "rating": 200, "fed": "main|2", "fed_rating": None}})
    for bad in (
        {"type": "bogus"},
        {"rating": 0},
        {"rating": 5000},
        {"rating": "big"},
        {"fed_rating": -3},
        {"three_phase": True},
    ):
        with pytest.raises(vol.Invalid):
            schema({**base, "changes": bad})


@pytest.mark.asyncio
async def test_the_commands_are_registered_with_the_integration() -> None:
    async with _home_assistant() as hass:
        from custom_components.ldata import display_options

        display_options.async_register_websocket(hass)
        registered = hass.data["websocket_api"]
        assert ps.GET in registered and ps.SAVE in registered
