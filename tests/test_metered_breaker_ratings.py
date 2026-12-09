"""The size of a breaker that Metering Accessories meter, given in the options.

Leviton stores no rating for such a breaker (its accessories report their own),
so the user gives it next to the breaker's name, as the size of a sub-panel's
feeder is given. The panel's Cloud Connected entity then lists the breaker with
that size, for the panel card to draw.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

from custom_components.ldata.binary_sensor import LdataCloudConnectedSensor
from custom_components.ldata.breaker_ratings import BREAKER_RATINGS, breaker_ratings, rating_of
from custom_components.ldata.ldata_service import LDATAService
from tests.test_metering_accessories import _panel, _record
from tests.test_options_flow import HA_INFORM_RATE, _entry, _flow

import pytest
import voluptuous as vol

FIELD = "Main Panel · 5/7 · Dryer (Amps)"


# ── What the service reports ──────────────────────────────────────────────


def test_the_service_lists_a_breaker_its_accessories_meter() -> None:
    data = LDATAService("", "", None).parse_panels([_panel()])

    assert data["panels"][0]["metered_breakers"] == [
        {"id": "DRYER", "name": "Dryer", "position": 5, "poles": 2, "accessories": ["MA-1", "MA-2"]},
    ]


def test_a_breaker_with_one_accessory_lists_that_one() -> None:
    panel = _panel()
    panel["residentialBreakers"][2] = _record("DRYER", 5, "NONE-2", name="Dryer", poles=2, lsbmaId="", lsbmaId2="MA-2")

    metered = LDATAService("", "", None).parse_panels([panel])["panels"][0]["metered_breakers"]

    assert [m["accessories"] for m in metered] == [["MA-2"]]


def test_a_record_naming_no_accessory_is_not_listed() -> None:
    """An empty lsbmaId pair is a standard breaker, which the unmonitored list covers."""
    panel = _panel()
    panel["residentialBreakers"].append(_record("PLAIN", 11, "NONE-2", name="Spare", poles=2, lsbmaId="", lsbmaId2=""))

    data = LDATAService("", "", None).parse_panels([panel])["panels"][0]

    assert [m["id"] for m in data["metered_breakers"]] == ["DRYER"]
    assert "PLAIN" in [b["id"] for b in data["dumb_breakers"]]


def test_a_panel_without_such_a_breaker_lists_none() -> None:
    panel = _panel()
    panel["residentialBreakers"] = [_record("PUMP", 9, "NONE-1", name="Well pump")]

    assert LDATAService("", "", None).parse_panels([panel])["panels"][0]["metered_breakers"] == []


# ── What the options hold ─────────────────────────────────────────────────


def test_given_sizes_are_read_by_panel_and_position() -> None:
    options = {BREAKER_RATINGS: {"main": {"5": 100, 7: 60.5}, "casita": {"1": 20}}}

    assert breaker_ratings(options) == {"main": {5: 100.0, 7: 60.5}, "casita": {1: 20.0}}
    assert rating_of(options, "main", 5) == 100.0
    assert rating_of(options, "main", "7") == 60.5
    assert rating_of(options, "main", 9) is None
    assert rating_of(options, "other", 5) is None
    assert rating_of(options, "main", "x") is None


def test_malformed_sizes_are_left_out() -> None:
    options = {
        BREAKER_RATINGS: {
            "main": {"5": 0, "6": -3, "7": "abc", "x": 10, "8": True, "9": 100},
            "bad": "no",
            3: {"1": 10},
        }
    }

    assert breaker_ratings(options) == {"main": {9: 100.0}}
    for junk in (None, [], "text", 5):
        assert breaker_ratings({BREAKER_RATINGS: junk}) == {}
    assert breaker_ratings({}) == {}


# ── The panel's Cloud Connected entity ────────────────────────────────────


def _cloud(options: dict, metered: list | None = None) -> dict:
    panel = {
        "id": "main",
        "name": "Main Panel",
        "connected": True,
        "serialNumber": "main",
        "metered_breakers": metered
        if metered is not None
        else [{"id": "DRYER", "name": "Dryer", "position": 5, "poles": 2, "accessories": ["MA-1", "MA-2"]}],
    }
    coordinator = MagicMock()
    coordinator.config_entry = SimpleNamespace(options=options)
    coordinator.data = {"panels": [panel], "breakers": {}}
    return LdataCloudConnectedSensor(coordinator, panel).extra_state_attributes


def test_the_cloud_entity_lists_the_breaker_without_a_size_until_one_is_given() -> None:
    assert _cloud({})["metered_breakers"] == [
        {"id": "DRYER", "name": "Dryer", "position": 5, "poles": 2, "accessories": ["MA-1", "MA-2"]},
    ]


def test_the_cloud_entity_lists_the_breaker_with_the_size_given() -> None:
    listed = _cloud({BREAKER_RATINGS: {"main": {"5": 100}}})["metered_breakers"]

    assert [m["rating"] for m in listed] == [100.0]
    # Another load center's breaker at the same position is another breaker.
    assert "rating" not in _cloud({BREAKER_RATINGS: {"casita": {"5": 100}}})["metered_breakers"][0]


def test_the_cloud_entity_lists_nothing_for_a_panel_with_no_such_breaker() -> None:
    assert _cloud({BREAKER_RATINGS: {"main": {"5": 100}}}, metered=[])["metered_breakers"] == []


# ── The options form ──────────────────────────────────────────────────────


def _load_center(*extra_panels, metered=None) -> SimpleNamespace:
    """A loaded entry's coordinator: a main panel with the dryer's breaker."""
    return SimpleNamespace(
        data={
            "panels": [
                {
                    "id": "main",
                    "name": "Main Panel",
                    "metered_breakers": metered
                    if metered is not None
                    else [{"id": "DRYER", "name": "Dryer", "position": 5, "poles": 2, "accessories": ["MA-1", "MA-2"]}],
                },
                *extra_panels,
            ],
            "breakers": {},
        }
    )


def _sizes(form):
    marker = next((m for m in form["data_schema"].schema if str(m) == BREAKER_RATINGS), None)
    return form["data_schema"].schema[marker] if marker is not None else None


def _suggested(form) -> dict:
    return {
        str(marker): (marker.description or {}).get("suggested_value")
        for marker in _sizes(form).schema.schema
    }


@pytest.mark.asyncio
async def test_the_form_has_no_section_without_a_metered_breaker() -> None:
    for coordinator in (None, _load_center(metered=[])):
        assert _sizes(await _flow(_entry({}), coordinator).async_step_init()) is None


@pytest.mark.asyncio
async def test_each_metered_breaker_gets_a_field_named_after_it() -> None:
    form = await _flow(_entry({}), _load_center()).async_step_init()

    section = _sizes(form)
    # Closed until there is something in it, with a field in amps.
    assert section.schema.schema and section.options["collapsed"] is True
    assert _suggested(form) == {FIELD: None}


@pytest.mark.asyncio
async def test_the_size_entered_is_stored_by_panel_and_position() -> None:
    result = await _flow(_entry({}), _load_center()).async_step_init({BREAKER_RATINGS: {FIELD: 100}})

    assert result["data"][BREAKER_RATINGS] == {"main": {"5": 100.0}}


@pytest.mark.asyncio
async def test_the_stored_size_is_suggested_with_the_section_open_and_can_be_emptied() -> None:
    entry = _entry({BREAKER_RATINGS: {"main": {"5": 100.0}}})

    form = await _flow(entry, _load_center()).async_step_init()
    assert _suggested(form) == {FIELD: 100.0}
    assert _sizes(form).options["collapsed"] is False

    # An emptied field is left out of the answer.
    result = await _flow(entry, _load_center()).async_step_init({BREAKER_RATINGS: {}})
    assert result["data"][BREAKER_RATINGS] == {}


@pytest.mark.asyncio
async def test_a_size_that_is_not_one_is_not_stored() -> None:
    form = await _flow(_entry({}), _load_center()).async_step_init()
    schema = _sizes(form).schema

    for junk in (0, -5, 1201):
        with pytest.raises(vol.Invalid):
            schema({FIELD: junk})


@pytest.mark.asyncio
async def test_sizes_of_breakers_the_form_does_not_show_are_kept() -> None:
    entry = _entry({BREAKER_RATINGS: {"main": {"5": 100.0, "9": 60.0}, "gone": {"1": 30.0}}})

    result = await _flow(entry, _load_center()).async_step_init({BREAKER_RATINGS: {FIELD: 90}})

    assert result["data"][BREAKER_RATINGS] == {"main": {"5": 90.0, "9": 60.0}, "gone": {"1": 30.0}}


@pytest.mark.asyncio
async def test_sizes_are_left_alone_without_their_section() -> None:
    """Not loaded, the form has no section; a submission without it changes nothing."""
    stored = {"main": {"5": 100.0}}
    entry = _entry({BREAKER_RATINGS: stored})

    for coordinator in (None, _load_center(metered=[])):
        result = await _flow(entry, coordinator).async_step_init({HA_INFORM_RATE: 30.0})
        assert result["data"][BREAKER_RATINGS] == stored


@pytest.mark.asyncio
async def test_breakers_with_the_same_name_and_position_get_their_own_fields() -> None:
    twin = {"id": "p2", "name": "Main Panel", "metered_breakers": [
        {"id": "D2", "name": "Dryer", "position": 5, "poles": 2, "accessories": ["X"]},
    ]}

    form = await _flow(_entry({}), _load_center(twin)).async_step_init()

    assert [str(m) for m in _sizes(form).schema.schema] == [FIELD, "Main Panel · 5/7 · Dryer (p2 5) (Amps)"]
    result = await _flow(_entry({}), _load_center(twin)).async_step_init(
        {BREAKER_RATINGS: {FIELD: 100, "Main Panel · 5/7 · Dryer (p2 5) (Amps)": 60}}
    )
    assert result["data"][BREAKER_RATINGS] == {"main": {"5": 100.0}, "p2": {"5": 60.0}}


@pytest.mark.asyncio
async def test_a_refused_form_comes_back_with_the_size_that_was_typed() -> None:
    casita = {"id": "casita", "name": "Casita", "dumb_breakers": [{"id": "d2", "name": "Main Feed", "position": 1, "poles": 1}]}
    coordinator = _load_center(casita)
    coordinator.data["panels"][0]["dumb_breakers"] = [{"id": "d1", "name": "Casita Feed", "position": 38, "poles": 2}]
    flow = _flow(_entry({}), coordinator)
    await flow.async_step_init()

    # Two load centers fed from each other is refused.
    form = await flow.async_step_init(
        {
            "sub_panels": {"Casita": "main|38", "Main Panel": "casita|1"},
            BREAKER_RATINGS: {FIELD: 100},
        }
    )

    assert form["errors"] == {"base": "sub_panel_loop"}
    assert _suggested(form) == {FIELD: 100}
