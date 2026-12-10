"""The panel card finds a breaker's older Daily entity id, and does not hint at a switch that cannot exist (#131)."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

CARD = (Path(__file__).parent.parent / "custom_components" / "ldata" / "www" / "ldata-panel-card.js").read_text()
NODE = shutil.which("node") is not None
pytestmark = pytest.mark.skipif(not NODE, reason="needs node")


def _function(name: str) -> str:
    start = CARD.index(f"function {name}(")
    return CARD[start : CARD.index("\n}\n", start) + 3]


def _const(name: str) -> str:
    start = CARD.index(f"const {name} = [")
    return CARD[start : CARD.index("\n];\n", start) + 4]


def _node(script: str) -> list:
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout.strip().split("\n")
    return [json.loads(line) for line in out]


ROLES = (
    _const("BREAKER_ROLES")
    + "const SUFFIX_RE = new Map();\n"
    + _function("suffixRe")
    + _function("matchRoles")
) if NODE else ""


def _roles(ids: list[str]) -> dict:
    script = ROLES + f"\nconst m = matchRoles({json.dumps(ids)}, BREAKER_ROLES);\nconsole.log(JSON.stringify(m.roles));\nconsole.log(JSON.stringify([...m.used]));"
    return _node(script)[0]


def test_an_older_daily_entity_id_is_the_daily_consumption() -> None:
    roles = _roles(
        [
            "sensor.inlaw_watts",
            "sensor.inlaw_total_daily_energy",
            "sensor.inlaw_consumption",
        ]
    )
    assert roles["dailyConsumption"] == "sensor.inlaw_total_daily_energy"
    assert roles["consumption"] == "sensor.inlaw_consumption"
    assert roles["watts"] == "sensor.inlaw_watts"


def test_the_current_entity_id_wins_when_both_exist() -> None:
    roles = _roles(["sensor.x_total_daily_energy", "sensor.x_daily_consumption"])
    assert roles["dailyConsumption"] == "sensor.x_daily_consumption"


def test_a_collision_suffix_is_still_accepted() -> None:
    assert _roles(["sensor.x_total_daily_energy_2"])["dailyConsumption"] == "sensor.x_total_daily_energy_2"


def test_the_older_id_is_not_taken_for_anything_else() -> None:
    roles = _roles(["sensor.x_total_daily_energy"])
    assert "consumption" not in roles and "import" not in roles and "dailyImport" not in roles


def test_a_role_is_only_filled_once() -> None:
    ids = ["sensor.a_watts", "sensor.b_watts"]
    script = ROLES + f"\nconsole.log(JSON.stringify(matchRoles({json.dumps(ids)}, BREAKER_ROLES).roles.watts));"
    assert _node(script)[0] == "sensor.a_watts"


# ── the controls hint ───────────────────────────────────────────────────

def _controls(slot: dict) -> str:
    start = CARD.index("  _detailControlsHtml(s) {")
    method = CARD[start : CARD.index("\n  }\n", start) + 5]
    script = (
        "const esc = (v) => String(v);\nconst icon = () => '';\n"
        f"class C {{ constructor() {{ this._t = (k) => k; this._html = (k) => '[' + k + ']'; }}\n{method}}}\n"
        f"console.log(JSON.stringify(new C()._detailControlsHtml({json.dumps(slot)})));"
    )
    return _node(script)[0]


def test_a_smart_breaker_without_control_is_told_how_to_turn_it_on() -> None:
    html = _controls({"roles": {}})
    assert "[card.detail.control_disabled]" in html


def test_a_metered_breaker_is_not_told_to_turn_on_control() -> None:
    html = _controls({"roles": {}, "metered": True})
    assert "control_disabled" not in html
    assert "[card.detail.identify_disabled]" in html  # its Identify hint stays, and is true


def test_a_metered_breaker_keeps_its_blink_control() -> None:
    html = _controls({"roles": {"blink": "switch.x"}, "metered": True})
    assert "control_disabled" not in html and "d-blink" in html


def test_the_merged_slot_is_marked_metered() -> None:
    script = (
        "const numOrNull = (v) => { const n = Number(v);"
        ' return v === null || v === undefined || v === "" || !Number.isFinite(n) ? null : n; };\n'
        + _function("mergeMetered")
        + """
const acc = (id, position) => ({ kind: "smart", position, poles: 1, breakerId: id, name: "Inlaw", gen1: true, roles: {}, others: [] });
const out = mergeMetered([acc("A", 1), acc("B", 3)], [{ position: 1, poles: 2, name: "Inlaw Suite", accessories: ["A", "B"] }]);
console.log(JSON.stringify(out.map((s) => [s.position, s.metered === true])));
"""
    )
    assert _node(script)[0] == [[1, True]]


def test_an_ordinary_breaker_is_not_marked_metered() -> None:
    script = (
        "const numOrNull = (v) => v;\n"
        + _function("mergeMetered")
        + """
const slot = { kind: "smart", position: 5, poles: 1, breakerId: "SMART", roles: {} };
console.log(JSON.stringify(mergeMetered([slot], [{ position: 1, poles: 2, accessories: ["A", "B"] }]).map((s) => s.metered === true)));
"""
    )
    assert _node(script)[0] == [False]
