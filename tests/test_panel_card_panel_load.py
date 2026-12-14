"""panel_load: grid shows the grid clamp as the panel load, split into monitored and unmonitored load."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

CARD = (Path(__file__).parent.parent / "custom_components" / "ldata" / "www" / "ldata-panel-card.js").read_text(encoding="utf-8")
NODE = shutil.which("node") is not None
pytestmark = pytest.mark.skipif(not NODE, reason="needs node")


def _function(name: str) -> str:
    start = CARD.index(f"function {name}(")
    return CARD[start : CARD.index("\n}\n", start) + 3]


def _const_fn(name: str) -> str:
    """A top-level helper declared as const, up to the blank line after it."""
    start = CARD.index(f"const {name} = ")
    return CARD[start : CARD.index("\n\n", start)] + "\n"


def _method(name: str) -> str:
    at = CARD.find(f"\n  {name}(")
    start = (at if at >= 0 else CARD.index(f"\n  async {name}(")) + 1
    return CARD[start : CARD.index("\n  }\n", start) + 5]


def _node(script: str) -> list:
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout.strip().split("\n")
    return [json.loads(line) for line in out]


PICK = _function("pickGridClamp") if NODE else ""


def _pick(cts: list[dict], usage: dict[str, str | None], main: bool = False) -> str | None:
    """The device id of the clamp picked, or None."""
    script = (
        PICK
        + f"\nconst usage = {json.dumps(usage)};\n"
        + f"const got = pickGridClamp({json.dumps(cts)}, (c) => usage[c.deviceId], {json.dumps(main)});\n"
        + "console.log(JSON.stringify(got ? got.deviceId : null));"
    )
    return _node(script)[0]


def _ct(device: str, name: str, watts: str | None = None) -> dict:
    return {"deviceId": device, "name": name, "roles": {"watts": watts or f"sensor.{name.lower()}_watts"}}


def test_the_clamp_leviton_calls_grid_is_the_grid_clamp_whatever_it_is_named() -> None:
    cts = [_ct("a", "Solar"), _ct("b", "Main Panel - Basement - Grid Power", "sensor.basement_cts_watts")]
    assert _pick(cts, {"a": "SOLAR", "b": "GRID"}) == "b"


def test_an_lwhem_calls_its_grid_clamp_grid_power() -> None:
    """The usageType an LWHEM sends, which also names the clamp's device."""
    cts = [_ct("s", "SOLAR"), _ct("g", "GRID_POWER")]
    assert _pick(cts, {"s": "SOLAR", "g": "GRID_POWER"}) == "g"
    # Renamed, device and entity alike: only the usage says which it is.
    assert _pick([_ct("g", "Service entrance", "sensor.service_watts")], {"g": "GRID_POWER"}) == "g"


def test_a_usage_that_only_starts_like_grid_is_not_the_grid() -> None:
    for usage in ("GRIDLESS", "GRID_TIE_SOLAR", "SOLAR"):
        assert _pick([_ct("a", "Meter")], {"a": usage}) is None


def test_usage_wins_over_a_name() -> None:
    cts = [_ct("a", "Grid tie solar"), _ct("b", "Meter")]
    assert _pick(cts, {"a": "SOLAR", "b": "GRID"}) == "b"


def test_a_clamp_without_a_usage_is_found_by_its_name() -> None:
    assert _pick([_ct("a", "Solar"), _ct("b", "Grid")], {}) == "b"
    assert _pick([_ct("a", "Solar"), _ct("b", "Meter", "sensor.main_grid_watts")], {}) == "b"


def test_a_sub_panels_feed_clamp_is_found_by_its_name_whatever_its_usage() -> None:
    cts = [_ct("a", "Sub Panel - Basement - Grid Power", "sensor.sub_panel_basement_grid_power_watts")]
    assert _pick(cts, {"a": "SOME_OTHER_USAGE"}) == "a"
    # A clamp Leviton types as the grid still comes first.
    assert _pick([*cts, _ct("b", "Meter")], {"a": "SOME_OTHER_USAGE", "b": "GRID_POWER"}) == "b"


def test_a_solar_clamp_is_not_taken_for_grid_by_name() -> None:
    for usage in ("SOLAR", "GRID_TIE_SOLAR"):
        assert _pick([_ct("a", "Grid tie solar")], {"a": usage}) is None


def test_a_name_must_be_the_word_grid() -> None:
    assert _pick([_ct("a", "Gridiron")], {}) is None


def test_no_grid_clamp_is_none() -> None:
    assert _pick([_ct("a", "Solar")], {"a": "SOLAR"}) is None
    assert _pick([], {}) is None


def test_a_clamp_without_a_watts_sensor_is_not_picked() -> None:
    cts = [{"deviceId": "a", "name": "Grid", "roles": {"amps": "sensor.grid_amps"}}]
    assert _pick(cts, {"a": "GRID"}) is None


# ── The header ──────────────────────────────────────────────────────────

METHODS = (
    ",\n".join(
        _method(n).rstrip()
        for n in (
            "_headDynamics",
            "_headHtml",
            "_patchHead",
            "_watts",
            "_nf",
            "_set",
            "_gridClamp",
            "_gridCandidate",
            "_solarBreakers",
            "_solarFeed",
            "_canSettings",
            "_onChange",
        )
    )
    if NODE
    else ""
)


def _harness(extra: str) -> str:
    return f"""
const layoutOf = (eid, s) => (s && s.attributes) || {{}};
{_const_fn('numOrNull')}
{_const_fn('esc')}
{_function('panelLoadMode')}
{_function('pickGridClamp')}
const icon = (name) => `<svg data-icon="${{name}}"></svg>`;
const head = {{
  {METHODS}
}};
const base = {{
  _fmtCache: new Map(), _numGrouping: true, _numLocale: "en-US",
  _t: (k) => k, _capacity: () => 0, _config: {{}},
  _nf: head._nf, _watts: head._watts, _set: head._set,
  _gridClamp: head._gridClamp, _gridCandidate: head._gridCandidate, _canSettings: head._canSettings,
  _solarBreakers: head._solarBreakers, _solarFeed: head._solarFeed,
}};
{extra}
"""


GRID = '{ deviceId: "g", name: "GRID", roles: { watts: "sensor.grid_watts" } }'
SOLAR = '{ deviceId: "s", name: "SOLAR", roles: { watts: "sensor.solar_watts" } }'


def _dynamics(config: dict, cloud_attr: str | None, states: dict, candidate: bool = True) -> dict:
    cloud = {"binary_sensor.p_cloud": {"state": "on", "attributes": {"panel_load": cloud_attr} if cloud_attr else {}}}
    script = _harness(
        f"""
const d = {{
  panel: {{ roles: {{ watts: "sensor.p_watts", amps: "sensor.p_amps", cloud: "binary_sensor.p_cloud" }} }},
  cts: [{GRID if candidate else ""}],
}};
const self = {{ ...base, _config: {json.dumps(config)} }};
const h = head._headDynamics.call(self, {json.dumps({**cloud, **states})}, d);
console.log(JSON.stringify({{ grid: h.grid, gridWatts: h.gridWatts, watts: h.watts }}));
"""
    )
    return _node(script)[0]


def _patched(h: dict) -> dict:
    script = _harness(
        f"""
const els = {{}};
for (const k of ["total", "amps", "monitored", "unmonitored", "l1", "l2", "freq", "today", "todayImport", "use"]) els[k] = {{ textContent: "" }};
const self = {{ ...base, _headEls: els, _headCache: {{}} }};
const h = {{ voltsL1: null, voltsL2: null, ampsL1: null, ampsL2: null, freq: null, today: null, todayImport: null, cts: [],
  capacity: Infinity, busiest: null, cloud: null, rssi: null, fwAvailable: false, overVoltage: false, underVoltage: false, ...{json.dumps(h)} }};
try {{ head._patchHead.call(self, h); }} catch (e) {{ /* the lights below the numbers are not under test */ }}
console.log(JSON.stringify(Object.fromEntries(Object.entries(els).map(([k, v]) => [k, v.textContent]))));
"""
    )
    return _node(script)[0]


def test_in_grid_mode_the_total_is_the_clamp_and_the_amps_are_left_out() -> None:
    out = _patched({"grid": True, "gridWatts": 1115, "watts": 492, "amps": 5.6})
    assert out["total"] == "1.12 kW"
    assert out["amps"] == ""
    assert out["monitored"] == "492 W"
    assert out["unmonitored"] == "623 W"


def test_the_unmonitored_load_is_never_negative() -> None:
    out = _patched({"grid": True, "gridWatts": 400, "watts": 492, "amps": 5.6})
    assert out["unmonitored"] == "0 W"


def test_a_large_total_is_in_kilowatts() -> None:
    out = _patched({"grid": True, "gridWatts": 2940, "watts": 662, "amps": 5.6})
    assert out["total"] == "2.94 kW"
    assert out["unmonitored"] == "2,278 W"


def test_without_a_grid_reading_the_split_is_dashes() -> None:
    out = _patched({"grid": True, "gridWatts": None, "watts": 492, "amps": 5.6})
    assert out["total"] == "—"
    assert out["monitored"] == "492 W"
    assert out["unmonitored"] == "—"


def test_the_default_header_is_unchanged() -> None:
    out = _patched({"grid": False, "gridWatts": None, "watts": 492, "amps": 5.6})
    assert out["total"] == "492 W"
    assert out["amps"] == "5.6 A"
    assert out["monitored"] == ""
    assert out["unmonitored"] == ""


STATES = {"sensor.p_watts": {"state": "492"}, "sensor.grid_watts": {"state": "1115"}, "sensor.p_amps": {"state": "5.6"}}
ON = {"grid": True, "gridWatts": 1115, "watts": 492}
OFF = {"grid": False, "gridWatts": None, "watts": 492}


def test_the_integrations_setting_turns_the_grid_on() -> None:
    assert _dynamics({}, "grid", STATES) == ON
    assert _dynamics({}, "monitored", STATES) == OFF
    assert _dynamics({}, None, STATES) == OFF


def test_a_card_saying_nothing_or_auto_follows_the_integration() -> None:
    assert _dynamics({"panel_load": "auto"}, "grid", STATES) == ON
    assert _dynamics({"panel_load": None}, "grid", STATES) == ON


def test_a_cards_own_setting_wins_over_the_integrations() -> None:
    assert _dynamics({"panel_load": "grid"}, "monitored", STATES) == ON
    assert _dynamics({"panel_load": "monitored"}, "grid", STATES) == OFF


def test_without_a_grid_clamp_the_setting_changes_nothing() -> None:
    assert _dynamics({"panel_load": "grid"}, "grid", STATES, candidate=False) == OFF


def _mode(own: str | None, attrs: dict | None) -> str:
    script = _function("panelLoadMode") + f"console.log(JSON.stringify(panelLoadMode({json.dumps(own)}, {json.dumps({'attributes': attrs} if attrs is not None else None)})));"
    return _node(script)[0]


def test_the_mode_is_monitored_unless_grid_is_asked_for() -> None:
    assert _mode(None, None) == "monitored"
    assert _mode(None, {}) == "monitored"
    assert _mode(None, {"panel_load": "bogus"}) == "monitored"
    assert _mode("bogus", {"panel_load": "grid"}) == "grid"


def _markup(
    *, mode: str, admin: bool = True, nested: bool = False, cloud: bool = True, device: bool = True, solar: bool = False
) -> str:
    script = _harness(
        f"""
const gc = {GRID};
const sol = {SOLAR};
const roles = {{ watts: "sensor.p_watts", amps: "sensor.p_amps", voltsL1: "sensor.v1" }};
if ({json.dumps(cloud)}) roles.cloud = "binary_sensor.p_cloud";
const self = {{
  ...base,
  _hass: {{ user: {{ is_admin: {json.dumps(admin)} }}, states: {{
    "binary_sensor.p_cloud": {{ attributes: {{ panel_load: {json.dumps(mode)} }} }},
    "sensor.a_breaker_state": {{ attributes: {{ branch_type: {json.dumps("Solar" if solar else "Lights")} }} }},
  }} }},
  _config: {{ show_panel_info: true{', device_id: "dev"' if device else ''} }},
  _noSettings: {json.dumps(nested)},
  _disc: {{ panel: {{ roles }}, cts: [gc, sol], breakers: [{{ roles: {{ breakerState: "sensor.a_breaker_state" }} }}] }},
}};
console.log(JSON.stringify(head._headHtml.call(self, {{ title: "Panel" }})));
"""
    )
    return _node(script)[0]


def test_grid_mode_markup_swaps_the_grid_cell_for_the_split_and_keeps_other_clamps() -> None:
    html = _markup(mode="grid")
    assert 'data-eid="sensor.grid_watts"' in html.split('class="m-grid"')[0]  # the big number opens the clamp
    assert 'data-h="monitored"' in html
    assert 'data-h="unmonitored"' in html
    assert 'data-h="ct0"' not in html  # the grid clamp's own cell
    assert 'data-h="ct1"' in html  # solar stays
    assert "m-cell--static" in html


def test_the_unmonitored_cell_is_not_a_button() -> None:
    html = _markup(mode="grid")
    cell = re.search(r'<div class="m-cell m-cell--static">.*?</div>', html)
    assert cell and "button" not in cell.group(0)


def test_default_markup_has_no_split() -> None:
    html = _markup(mode="monitored")
    assert "monitored" not in html.replace("card.meter.", "")
    assert 'data-h="ct0"' in html and 'data-h="ct1"' in html
    assert 'data-eid="sensor.p_watts"' in html.split('class="m-grid"')[0]


# ── The gear ────────────────────────────────────────────────────────────


def test_an_administrator_gets_the_gear() -> None:
    html = _markup(mode="monitored")
    assert 'class="gear" data-act="settings"' in html
    assert 'data-icon="gear"' in html


def test_someone_who_is_not_an_administrator_does_not() -> None:
    assert "gear" not in _markup(mode="monitored", admin=False)


def test_a_panel_inside_a_sub_panel_dialog_has_no_gear() -> None:
    assert "gear" not in _markup(mode="monitored", nested=True)


def test_without_the_cloud_entity_or_a_device_there_is_no_gear() -> None:
    assert "gear" not in _markup(mode="monitored", cloud=False)
    assert "gear" not in _markup(mode="monitored", device=False)


# ── The settings and the strings ───────────────────────────────────────


def test_the_editor_offers_auto_first_and_defaults_to_it() -> None:
    assert '{ value: "auto", label: t("editor.panel_load_auto") },' in CARD
    assert 'panel_load: "auto",\n};' in CARD
    assert 'panel_load: "editor.panel_load"' in CARD
    assert 'panel_load: "editor.panel_load_help"' in CARD


def test_the_sub_panel_dialog_keeps_the_gear_off_its_card() -> None:
    assert "card._noSettings = true;" in CARD


# ── The settings sheet: choosing, saving and showing ───────────────────

VIEW = {
    "panel_id": "garage",
    "type": "sub",
    "rating": 100,
    "fed": {
        "choices": [
            {"value": "none", "label": "Not fed from another load center"},
            {"value": "main|2", "label": "Main · 2/4 · Garage feed · 60 A"},
        ],
        "value": "main|2",
        "rating": 50,
    },
}

SHEET_METHODS = (
    "_onChange",
    "_openSettings",
    "_settingError",
    "_settingStatus",
    "_syncSave",
    "_lockSettings",
    "_loadPanelSettings",
    "_renderPanelFields",
    "_syncSettings",
    "_saveSettings",
    "_gridCandidate",
    "_canSettings",
)


def _fields(script: str, *, config: str = '{ device_id: "dev" }', attrs: str = '{ panel_load: "grid" }', cts: str = "[]", states: str = "{}") -> list:
    """Run script against a card whose settings sheet is a set of plain objects."""
    methods = ",\n".join(_method(n).rstrip() for n in SHEET_METHODS)
    return _node(
        _harness(
            f"""
const sheet = {{
  {methods}
}};
const rec = {{ calls: [], log: [] }};
const mk = (o = {{}}) => ({{ hidden: false, textContent: "", disabled: false, value: "", innerHTML: "", ...o }});
const els = {{
  panel_load: mk({{ value: "monitored" }}), own: mk({{ hidden: true }}), nogrid: mk({{ hidden: true }}),
  err: mk({{ hidden: true }}), status: mk(), save: mk({{ disabled: true }}), panel: mk({{ hidden: true }}),
  type: mk({{ value: "sub" }}), fed: mk(),
}};
els.panel.querySelector = (q) => ({{ focus: () => rec.log.push("focus " + q) }});
const controls = [els.panel_load, els.type, els.fed];
const inner = mk();
const dlg = {{
  open: false,
  showModal() {{ this.open = true; rec.log.push("showModal"); }},
  close() {{ this.open = false; }},
  querySelector(q) {{
    if (q === ".dlg-in") return inner;
    const set = q.match(/data-set="(\\w+)"/);
    if (set) return els[set[1]] || null;
    return q.includes("set-save") ? els.save : null;
  }},
  querySelectorAll: () => controls,
}};
const VIEW = {json.dumps(VIEW)};
const STATES = {{
  "binary_sensor.p_cloud": {{ attributes: {attrs} }},
  "sensor.ct_watts": {{ state: "1000", attributes: {{ usage_type: "GRID" }} }},
  ...{states},
}};
const make = (extra = {{}}) => {{
  const self = {{
    ...base,
    ...sheet,
    _dlgSettings: dlg,
    _t: (k) => k,
    _config: {config},
    _panelSettings: null,
    _draft: {{}},
    _disc: {{ panel: {{ roles: {{ cloud: "binary_sensor.p_cloud" }} }}, cts: {cts} }},
    _hass: {{ user: {{ is_admin: true }}, states: STATES, callWS: async (m) => {{ rec.calls.push(m); return JSON.parse(JSON.stringify(VIEW)); }} }},
  }};
  Object.assign(self, extra);
  return self;
}};
{script}
"""
        )
    )


CT = '[{ deviceId: "c", name: "CT 1", roles: { watts: "sensor.ct_watts" } }]'


# ── Reading what is saved ──────────────────────────────────────────────


def test_the_settings_are_read_for_this_load_center_and_shown() -> None:
    out = _fields(
        """
const self = make();
(async () => {
  await self._loadPanelSettings();
  console.log(JSON.stringify({ calls: rec.calls, hidden: els.panel.hidden, shown: !!self._panelSettings }));
})();
"""
    )
    assert out == [{"calls": [{"type": "ldata/panel_settings", "device_id": "dev"}], "hidden": False, "shown": True}]


def test_when_they_cannot_be_read_the_sheet_keeps_only_the_panel_load_setting() -> None:
    out = _fields(
        """
const self = make({ _hass: { callWS: async () => { throw new Error("nope"); } } });
(async () => {
  await self._loadPanelSettings();
  console.log(JSON.stringify({ hidden: els.panel.hidden, shown: !!self._panelSettings }));
})();
"""
    )
    assert out == [{"hidden": True, "shown": False}]


def test_an_answer_that_arrives_after_the_sheet_was_opened_again_is_ignored() -> None:
    out = _fields(
        """
let release;
const self = make({ _hass: { callWS: () => new Promise((resolve) => { release = () => resolve(VIEW); }) } });
(async () => {
  const first = self._loadPanelSettings();
  self._setSeq = (self._setSeq || 0) + 1; // the sheet was opened again
  release();
  await first;
  console.log(JSON.stringify({ shown: !!self._panelSettings, hidden: els.panel.hidden }));
})();
"""
    )
    assert out == [{"shown": False, "hidden": True}]


# ── Opening it ─────────────────────────────────────────────────────────


def test_opening_the_sheet_shows_what_is_saved_at_once() -> None:
    """The sheet is filled in once it is open, not before (a closed one is left alone)."""
    out = _fields(
        """
const self = make();
self._openSettings();
console.log(JSON.stringify({ value: els.panel_load.value, log: rec.log.slice(0, 1), open: dlg.open }));
"""
    )
    assert out == [{"value": "grid", "log": ["showModal"], "open": True}]


def test_opening_the_sheet_again_starts_without_a_draft() -> None:
    out = _fields(
        """
const self = make({ _draft: { type: "main" }, _savedLoad: "grid" });
self._openSettings();
console.log(JSON.stringify({ draft: self._draft, saved: self._savedLoad }));
"""
    )
    assert out == [{"draft": {}, "saved": None}]


def test_the_sheet_does_not_open_for_someone_who_may_not_save() -> None:
    out = _fields(
        """
const self = make({ _hass: { user: { is_admin: false }, states: STATES, callWS: async () => ({}) } });
self._openSettings();
console.log(JSON.stringify({ open: dlg.open }));
"""
    )
    assert out == [{"open": False}]


# ── Showing it ─────────────────────────────────────────────────────────


def _html(view: dict | None, config: str = '{ device_id: "dev" }', draft: dict | None = None) -> str:
    out = _fields(
        f"""
const self = make({{ _panelSettings: {json.dumps(view)}, _draft: {json.dumps(draft or {})} }});
self._renderPanelFields();
console.log(JSON.stringify({{ html: els.panel.innerHTML, hidden: els.panel.hidden }}));
""",
        config=config,
    )
    assert out[0]["hidden"] is (view is None)
    return out[0]["html"]


def test_the_sheet_offers_the_type_with_the_current_one_chosen() -> None:
    html = _html(VIEW)
    assert 'data-set="type"' in html
    assert re.search(r'<option value="sub" selected>card\.settings\.type_sub', html)
    assert '<option value="main">card.settings.type_main<' in html
    assert '<option value="main_hidden">card.settings.type_main_hidden<' in html


def test_the_sheet_offers_the_capacity_with_its_current_value_and_its_limits() -> None:
    html = _html(VIEW)
    assert re.search(r'data-set="rating" value="100"', html)
    assert 'min="1" max="1200"' in html
    # Its own help: an empty box here means none, not "as in the options".
    assert "card.settings.capacity_help" in html
    assert "editor.load_capacity_help" not in html
    assert re.search(r'data-set="rating" value=""', _html({**VIEW, "rating": None}))


def test_the_sheet_offers_the_feeders_with_the_current_one_chosen_and_the_none_choice_named() -> None:
    html = _html(VIEW)
    assert re.search(r'<option value="main\|2" selected>Main · 2/4 · Garage feed · 60 A', html)
    assert '<option value="none">card.settings.fed_none</option>' in html
    assert "Not fed from another load center" not in html


def test_the_feeders_size_is_asked_only_while_something_feeds_the_load_center() -> None:
    assert re.search(r'data-set="fed_rating" value="50"', _html(VIEW))
    unfed = {**VIEW, "fed": {**VIEW["fed"], "value": "none", "rating": None}}
    html = _html(unfed)
    assert 'data-set="fed"' in html
    assert "fed_rating" not in html


def test_a_load_center_that_cannot_be_fed_has_no_feeder_fields() -> None:
    html = _html({**VIEW, "fed": None})
    assert 'data-set="type"' in html and 'data-set="rating"' in html
    assert 'data-set="fed"' not in html and "fed_rating" not in html


def test_the_sheet_says_when_the_card_has_its_own_load_capacity() -> None:
    assert "card.settings.capacity_overridden" not in _html(VIEW)
    assert "card.settings.capacity_overridden" in _html(VIEW, '{ device_id: "dev", load_capacity: 150 }')


def test_the_sheet_hides_the_fields_without_settings() -> None:
    assert _html(None) == ""


def test_what_was_chosen_is_shown_over_what_is_saved() -> None:
    html = _html(VIEW, draft={"type": "main", "rating": 250, "fed": "none"})
    assert re.search(r'<option value="main" selected>', html)
    assert re.search(r'data-set="rating" value="250"', html)
    assert re.search(r'<option value="none" selected>', html)
    assert "fed_rating" not in html  # nothing feeds it any more
    assert re.search(r'data-set="rating" value=""', _html(VIEW, draft={"rating": None}))


def test_choosing_what_feeds_it_draws_the_fields_again_and_keeps_the_focus() -> None:
    out = _fields(
        """
const self = make({ _panelSettings: VIEW });
head._onChange.call(self, { target: { dataset: { set: "fed" }, value: "none" } });
console.log(JSON.stringify(rec.log));
"""
    )
    assert out == [['focus [data-set="fed"]']]


# ── Choosing (nothing is saved yet) ────────────────────────────────────


def _chose(set_: str, value: str, **extra) -> dict:
    return _fields(
        f"""
const self = make({{ _panelSettings: VIEW }});
self._renderPanelFields = () => rec.log.push("rendered");
head._onChange.call(self, {{ target: {{ dataset: {{ set: "{set_}" }}, value: "{value}" }} }});
console.log(JSON.stringify({{ draft: self._draft, calls: rec.calls, err: els.err.textContent, save: els.save.disabled, log: rec.log }}));
"""
    )[0]


def test_a_choice_is_kept_as_a_draft_and_nothing_is_sent() -> None:
    for what, value, kept in (
        ("panel_load", "grid", "grid"),
        ("type", "main", "main"),
        ("fed", "main|2", "main|2"),
        ("rating", "200", 200),
        ("fed_rating", "45", 45),
    ):
        out = _chose(what, value)
        assert out["draft"] == {what: kept}
        assert out["calls"] == []
        assert out["save"] is False


def test_an_emptied_size_is_a_draft_that_takes_it_away() -> None:
    assert _chose("rating", "")["draft"] == {"rating": None}
    assert _chose("fed_rating", "  ")["draft"] == {"fed_rating": None}


def test_a_size_out_of_range_is_refused_at_once_and_the_box_goes_back() -> None:
    for bad in ("0", "-5", "1201", "lots"):
        out = _chose("rating", bad)
        assert out["draft"] == {}
        assert out["err"] == "card.settings.invalid_size"
        assert out["log"] == ["rendered"]
        assert out["save"] is True  # nothing to save


def test_the_save_button_waits_for_a_choice() -> None:
    out = _fields(
        """
const self = make();
self._syncSave();
const before = els.save.disabled;
self._draft = { type: "main" };
self._syncSave();
console.log(JSON.stringify([before, els.save.disabled]));
"""
    )
    assert out == [[True, False]]


def test_nothing_is_changed_while_a_save_is_under_way() -> None:
    out = _fields(
        """
const self = make({ _savingSetting: true });
head._onChange.call(self, { target: { dataset: { set: "type" }, value: "main" } });
console.log(JSON.stringify(self._draft));
"""
    )
    assert out == [{}]


def test_another_control_is_not_kept() -> None:
    out = _fields(
        """
const self = make();
head._onChange.call(self, { target: { dataset: { set: "other" }, value: "x" } });
head._onChange.call(self, { target: {} });
console.log(JSON.stringify(self._draft));
"""
    )
    assert out == [{}]


# ── Saving ─────────────────────────────────────────────────────────────


def test_saving_the_panel_load_sends_only_that_for_this_panel() -> None:
    out = _fields(
        """
const self = make({ _draft: { panel_load: "grid" } });
(async () => {
  await self._saveSettings();
  console.log(JSON.stringify({ calls: rec.calls, draft: self._draft, status: els.status.textContent, err: els.err.hidden, save: els.save.disabled, saving: !!self._savingSetting, locked: controls.map((c) => c.disabled) }));
})();
"""
    )
    assert out == [
        {
            "calls": [{"type": "ldata/display_options", "device_id": "dev", "options": {"panel_load": "grid"}}],
            "draft": {},
            "status": "card.settings.saved",
            "err": True,
            "save": True,
            "saving": False,
            "locked": [False, False, False],
        }
    ]


def test_saving_sends_every_load_center_choice_together_and_only_those() -> None:
    out = _fields(
        """
const self = make({ _draft: { type: "main", rating: null, fed: "none" } });
(async () => {
  await self._saveSettings();
  console.log(JSON.stringify({ calls: rec.calls, draft: self._draft }));
})();
"""
    )
    assert out == [
        {
            "calls": [{"type": "ldata/panel_settings_save", "device_id": "dev", "changes": {"type": "main", "rating": None, "fed": "none"}}],
            "draft": {},
        }
    ]


def test_saving_both_sends_the_panel_load_first() -> None:
    out = _fields(
        """
const self = make({ _draft: { type: "main", panel_load: "monitored" } });
(async () => {
  await self._saveSettings();
  console.log(JSON.stringify(rec.calls.map((c) => c.type)));
})();
"""
    )
    assert out == [["ldata/display_options", "ldata/panel_settings_save"]]


def test_saving_shows_the_answer_from_the_integration() -> None:
    out = _fields(
        """
const self = make({ _draft: { type: "main" }, _hass: { states: STATES, callWS: async () => ({ ...VIEW, type: "main" }) } });
(async () => {
  await self._saveSettings();
  console.log(JSON.stringify(self._panelSettings.type));
})();
"""
    )
    assert out == ["main"]


def test_the_controls_are_locked_while_saving() -> None:
    out = _fields(
        """
const self = make({ _draft: { type: "main" }, _hass: { states: STATES, callWS: async () => { rec.during = { locked: controls.map((c) => c.disabled), save: els.save.disabled }; return VIEW; } } });
(async () => {
  await self._saveSettings();
  console.log(JSON.stringify(rec.during));
})();
"""
    )
    assert out == [{"locked": [True, True, True], "save": True}]


def test_a_save_with_nothing_chosen_or_one_already_under_way_sends_nothing() -> None:
    out = _fields(
        """
(async () => {
  await make({ _draft: {} })._saveSettings();
  await make({ _draft: { type: "main" }, _savingSetting: true })._saveSettings();
  console.log(JSON.stringify(rec.calls));
})();
"""
    )
    assert out == [[]]


def _refused(code: str, draft: str = '{ fed: "main|2" }') -> dict:
    return _fields(
        f"""
const self = make({{ _draft: {draft}, _panelSettings: VIEW, _hass: {{ states: STATES, callWS: async () => {{ const e = new Error("x"); e.code = "{code}"; throw e; }} }} }});
(async () => {{
  await self._saveSettings();
  console.log(JSON.stringify({{ text: els.err.textContent, hidden: els.err.hidden, draft: self._draft, status: els.status.textContent, saving: !!self._savingSetting }}));
}})();
"""
    )[0]


def test_a_refused_save_names_the_reason_and_keeps_the_choices() -> None:
    out = _refused("sub_panel_loop")
    assert out == {"text": "card.settings.err_loop", "hidden": False, "draft": {"fed": "main|2"}, "status": "", "saving": False}
    assert _refused("sub_panel_same_breaker")["text"] == "card.settings.err_same"
    assert _refused("unknown_error")["text"] == "card.settings.failed"


def test_an_integration_that_was_not_restarted_says_so() -> None:
    out = _refused("unknown_command")
    assert out["text"] == "card.settings.restart"
    assert out["draft"] == {"fed": "main|2"}


def test_what_was_saved_leaves_the_draft_when_the_rest_fails() -> None:
    out = _fields(
        """
const self = make({ _draft: { panel_load: "grid", fed: "main|2" }, _hass: { states: STATES, callWS: async (m) => {
  rec.calls.push(m.type);
  if (m.type === "ldata/panel_settings_save") { const e = new Error("x"); e.code = "sub_panel_loop"; throw e; }
} } });
(async () => {
  await self._saveSettings();
  console.log(JSON.stringify({ calls: rec.calls, draft: self._draft, shown: self._savedLoad, err: els.err.textContent }));
})();
"""
    )
    assert out == [{"calls": ["ldata/display_options", "ldata/panel_settings_save"], "draft": {"fed": "main|2"}, "shown": "grid", "err": "card.settings.err_loop"}]


# ── Keeping the panel load on show ─────────────────────────────────────


def _synced(attrs: str, extra: str = "{}", config: str = '{ device_id: "dev" }') -> dict:
    return _fields(
        f"""
const self = make({extra});
self._dlgSettings.open = true;
self._syncSettings();
console.log(JSON.stringify({{ value: els.panel_load.value, own: els.own.hidden, saved: self._savedLoad }}));
""",
        attrs=attrs,
        config=config,
        cts=CT,
    )[0]


def test_the_sheet_follows_the_entity() -> None:
    assert _synced('{ panel_load: "grid" }')["value"] == "grid"
    assert _synced('{ panel_load: "monitored" }')["value"] == "monitored"
    assert _synced("{}")["value"] == "monitored"


def test_what_was_chosen_stays_on_show_over_the_entity() -> None:
    assert _synced('{ panel_load: "grid" }', '{ _draft: { panel_load: "monitored" } }')["value"] == "monitored"


def test_a_value_just_saved_stays_on_show_until_the_entity_agrees() -> None:
    assert _synced('{ panel_load: "monitored" }', '{ _savedLoad: "grid" }') == {"value": "grid", "own": True, "saved": "grid"}
    assert _synced('{ panel_load: "grid" }', '{ _savedLoad: "grid" }') == {"value": "grid", "own": True, "saved": None}


def test_the_sheet_says_when_the_card_has_its_own_panel_load_setting() -> None:
    assert _synced('{ panel_load: "grid" }', config='{ device_id: "dev", panel_load: "monitored" }')["own"] is False
    assert _synced('{ panel_load: "grid" }', config='{ device_id: "dev", panel_load: "grid" }')["own"] is False
    assert _synced('{ panel_load: "grid" }', config='{ device_id: "dev", panel_load: "auto" }')["own"] is True


def test_a_closed_sheet_and_one_being_saved_are_left_alone() -> None:
    out = _fields(
        """
const self = make();
self._syncSettings();
const closed = els.panel_load.value;
self._dlgSettings.open = true;
self._savingSetting = true;
self._syncSettings();
console.log(JSON.stringify([closed, els.panel_load.value]));
"""
    )
    assert out == [["monitored", "monitored"]]


# ── The grid clamp ─────────────────────────────────────────────────────


def _nogrid(value: str, *, cts: str = CT, states: str = "{}", config: str = '{ device_id: "dev" }') -> bool:
    return _fields(
        f"""
const self = make({{ _draft: {{ panel_load: "{value}" }} }});
self._dlgSettings.open = true;
self._syncSettings();
console.log(JSON.stringify(els.nogrid.hidden));
""",
        cts=cts,
        states=states,
        config=config,
    )[0]


def test_the_sheet_says_when_there_is_no_grid_clamp() -> None:
    no_clamp = '[{ deviceId: "s", name: "SOLAR", roles: { watts: "sensor.solar_watts" } }]'
    assert _nogrid("grid", cts=no_clamp, states='{ "sensor.solar_watts": { attributes: { usage_type: "SOLAR" } } }') is False
    assert _nogrid("grid", cts="[]") is False


def test_it_stays_quiet_with_a_grid_clamp_or_when_the_grid_is_not_wanted() -> None:
    assert _nogrid("grid") is True
    assert _nogrid("monitored", cts="[]") is True
    assert _nogrid("grid", cts="[]", config='{ device_id: "dev", panel_load: "monitored" }') is True


def _candidate(cts: str, states: str) -> str | None:
    return _fields(
        f"""
const self = make();
const c = self._gridCandidate({states}, {{ panel: {{ roles: {{ cloud: "binary_sensor.p_cloud" }} }}, cts: {cts} }});
console.log(JSON.stringify(c && c.deviceId));
"""
    )[0]


def test_the_grid_clamp_is_found_from_the_states_as_they_are_now() -> None:
    cts = '[{ deviceId: "c", name: "CT 1", roles: { watts: "sensor.ct_watts" } }]'
    # Its usage arrives after the card was drawn: the next look finds it.
    assert _candidate(cts, '{ "sensor.ct_watts": { attributes: {} } }') is None
    assert _candidate(cts, '{ "sensor.ct_watts": { attributes: { usage_type: "GRID" } } }') == "c"
    assert _candidate(cts, "{}") is None


# ── The strings and the wiring ─────────────────────────────────────────


def test_the_sheet_and_gear_are_wired() -> None:
    assert 'case "settings":' in CARD and 'case "set-close":' in CARD and 'case "set-save":' in CARD
    assert 'root.addEventListener("change"' in CARD
    assert "this._dlgSettings" in CARD
    assert 'type: "ldata/panel_settings"' in CARD
    assert 'type: "ldata/panel_settings_save"' in CARD
    assert 'type: "ldata/display_options"' in CARD
    assert ".set-b[hidden]" in CARD


def test_the_sheet_opens_before_it_is_filled_in() -> None:
    body = _method("_openSettings")
    assert body.index("showModal()") < body.index("this._syncSettings();")
    assert 'data-act="set-save"' in body and "disabled" in body
    assert "this._loadPanelSettings();" in body


# ── Layout ─────────────────────────────────────────────────────────────


def _rule(selector: str) -> str:
    start = CARD.index(f"\n{selector} {{")
    return CARD[start : CARD.index("}", start)]


def test_the_usage_line_never_reaches_past_its_column() -> None:
    """With the amps left out, the line is wider than the number above it."""
    use = _rule(".m-use")
    assert "width: 0; min-width: 100%" in use and "flex-wrap: wrap" in use
    assert "flex: 1 1 1.5em; max-width: 5.5em" in _rule(".m-usebar")
    assert "nowrap" not in _rule(".m-usecap")
    assert ".m-main:has(> .m-use:not([hidden])) { min-width: 11em; }" in CARD


def test_the_sheets_boxes_fit_the_sheet() -> None:
    assert "box-sizing: border-box;" in _rule(".set-s")


# ── Solar breakers ──────────────────────────────────────────────────────


def _solar(breakers: list[tuple[str | None, str | None]], total: float, grid: float, mode: str = "grid") -> dict:
    """The header for breakers given as (circuit type, watts state)."""
    states: dict = {
        "binary_sensor.p_cloud": {"state": "on", "attributes": {"panel_load": mode}},
        "sensor.p_watts": {"state": str(total), "attributes": {}},
        "sensor.grid_watts": {"state": str(grid), "attributes": {}},
    }
    roles = []
    for i, (kind, watts) in enumerate(breakers):
        states[f"sensor.b{i}_breaker_state"] = {"state": "ManualON", "attributes": {"branch_type": kind}}
        if watts is not None:
            states[f"sensor.b{i}_watts"] = {"state": watts, "attributes": {}}
        roles.append({"roles": {"breakerState": f"sensor.b{i}_breaker_state", "watts": f"sensor.b{i}_watts"}})
    script = _harness(
        f"""
const d = {{
  panel: {{ roles: {{ watts: "sensor.p_watts", cloud: "binary_sensor.p_cloud" }} }},
  cts: [{GRID}],
  breakers: {json.dumps(roles)},
}};
const h = head._headDynamics.call({{ ...base, _config: {{}} }}, {json.dumps(states)}, d);
console.log(JSON.stringify(h));
"""
    )
    h = _node(script)[0]
    keys = ("grid", "gridWatts", "watts", "solar")
    shown = _patched_keys({k: h[k] for k in keys if k in h})
    return {"head": h, "shown": shown}


def _patched_keys(h: dict) -> dict:
    script = _harness(
        f"""
const els = {{}};
for (const k of ["total", "amps", "solar", "monitored", "unmonitored"]) els[k] = {{ textContent: "" }};
const self = {{ ...base, _headEls: els, _headCache: {{}} }};
const h = {{ voltsL1: null, voltsL2: null, ampsL1: null, ampsL2: null, amps: null, freq: null, today: null, todayImport: null, cts: [],
  capacity: Infinity, busiest: null, cloud: null, rssi: null, fwAvailable: false, overVoltage: false, underVoltage: false, ...{json.dumps(h)} }};
try {{ head._patchHead.call(self, h); }} catch (e) {{ /* the lights below the numbers are not under test */ }}
console.log(JSON.stringify(Object.fromEntries(Object.entries(els).map(([k, v]) => [k, v.textContent]))));
"""
    )
    return _node(script)[0]


def test_solar_breakers_are_shown_apart_from_the_load() -> None:
    """Exporting: three solar breakers feed in 3,388 W and the load is 2,612 W."""
    out = _solar(
        [("Solar", "207"), ("Solar", "1565"), ("Solar", "1616"), ("Furnace", "2612")], total=2612, grid=-600
    )["shown"]
    assert out["total"] == "-600 W"
    assert out["solar"] == "3,388 W"
    assert out["monitored"] == "2,612 W"  # the panel's Watts sensor, as it is
    assert out["unmonitored"] == "176 W"  # -600 + 3388 - 2612


def test_a_solar_breaker_that_draws_feeds_nothing_in() -> None:
    out = _solar([("Solar", "-40"), ("Solar", "-260"), ("Lights", "500")], total=800, grid=900)["shown"]
    assert (out["solar"], out["monitored"], out["unmonitored"]) == ("0 W", "800 W", "100 W")


def test_a_solar_breaker_without_a_reading_leaves_solar_and_the_rest_unknown() -> None:
    for watts in ("unavailable", None):
        out = _solar([("Solar", watts), ("Lights", "500")], total=500, grid=100)["shown"]
        assert (out["solar"], out["monitored"], out["unmonitored"]) == ("—", "500 W", "—")
        assert out["total"] == "100 W"


def test_without_a_solar_breaker_nothing_changes() -> None:
    out = _solar([("Lights", "500"), ("", "20"), (None, "5")], total=525, grid=600)
    assert "solar" not in out["head"]
    assert (out["shown"]["solar"], out["shown"]["monitored"], out["shown"]["unmonitored"]) == ("", "525 W", "75 W")


def test_the_breakers_total_is_the_sensors_own() -> None:
    out = _solar([("Solar", "1000"), ("Lights", "500")], total=500, grid=-500, mode="monitored")
    assert "solar" not in out["head"]
    assert out["shown"]["total"] == "500 W"


def test_a_solar_cell_comes_with_solar_breakers_only() -> None:
    html = _markup(mode="grid", solar=True)
    assert html.index('data-h="solar"') < html.index('data-h="monitored"') < html.index('data-h="unmonitored"')
    assert 'data-eid="sensor.p_watts"' in html  # Monitored opens its history
    assert 'data-h="solar"' not in _markup(mode="grid")
    assert 'data-h="solar"' not in _markup(mode="monitored", solar=True)


def test_the_header_is_redrawn_when_a_circuit_type_arrives() -> None:
    assert "!!this._gridClamp(st, d) && this._solarBreakers(st, d).length > 0," in _method("_buildModel")


# ── A sub-panel's feed ──────────────────────────────────────────────────


def test_an_lwhem_in_a_sub_panel_calls_the_clamp_on_its_feed_sub_panel() -> None:
    """As Leviton reports them: the device is named after the usage too."""
    cts = [_ct("f", "SUB_PANEL", "sensor.sub_panel_watts")]
    assert _pick(cts, {"f": "SUB_PANEL"}) == "f"


def test_a_grid_clamp_comes_before_the_one_on_the_way_to_a_sub_panel() -> None:
    cts = [_ct("f", "SUB_PANEL"), _ct("g", "GRID_POWER")]
    usage = {"f": "SUB_PANEL", "g": "GRID_POWER"}
    assert _pick(cts, usage) == "g" and _pick(cts, usage, main=True) == "g"


def test_a_main_panel_never_takes_a_sub_panel_clamp_for_its_load() -> None:
    assert _pick([_ct("f", "SUB_PANEL")], {"f": "SUB_PANEL"}, main=True) is None


def test_two_sub_panel_clamps_need_a_name_to_tell_them_apart() -> None:
    cts = [_ct("a", "SUB_PANEL"), _ct("b", "Office")]
    usage = {"a": "SUB_PANEL", "b": "SUB_PANEL"}
    assert _pick(cts, usage) is None
    assert _pick([cts[0], _ct("b", "Grid")], usage) == "b"


@pytest.mark.parametrize(("kind", "found"), [("sub", "c"), ("main", None), ("main_hidden", None)])
def test_the_panel_type_decides_whether_a_sub_panel_clamp_counts(kind: str, found: str | None) -> None:
    cts = '[{ deviceId: "c", name: "SUB_PANEL", roles: { watts: "sensor.ct_watts" } }]'
    states = (
        '{ "sensor.ct_watts": { attributes: { usage_type: "SUB_PANEL" } }, '
        f'"binary_sensor.p_cloud": {{ attributes: {{ panel_type: "{kind}" }} }} }}'
    )
    assert _candidate(cts, states) == found
