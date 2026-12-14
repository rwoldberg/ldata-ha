"""The detail sheet shows both poles of a breaker that two accessories meter (#131)."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

CARD = (Path(__file__).parent.parent / "custom_components" / "ldata" / "www" / "ldata-panel-card.js").read_text(
    encoding="utf-8"
)
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="needs node")

ROLES = ["watts", "amps", "status", "dailyConsumption", "dailyImport", "consumption", "import"]


def _acc(pole: str, without: tuple = ()) -> dict:
    return {role: f"sensor.{pole}_{role.lower()}" for role in ROLES if role not in without}


def _sheet(slot: dict) -> str:
    start = CARD.index("  _detailSectionsHtml(s) {")
    method = CARD[start : CARD.index("\n  }\n", start) + 5]
    script = (
        "const esc = (v) => String(v);\nconst icon = () => '';\nconst opIsFine = () => true;\n"
        "class C {\n  constructor() { this._t = (k) => k.replace('card.detail.', ''); }\n"
        "  _raw(v) { return v; }\n  _friendly(eid) { return eid; }\n"
        f"{method}}}\n"
        f"console.log(JSON.stringify(new C()._detailSectionsHtml({json.dumps(slot)})));"
    )
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True, encoding="utf-8").stdout
    return json.loads(out)


def _rows(html: str) -> list:
    """(section, classes, label, entity id) of every row, in order."""
    rows, section = [], None
    for part in html.split("<"):
        if part.startswith('h3 class="sec-t">'):
            section = part.split(">", 1)[1]
        elif part.startswith('button type="button" class="row'):
            classes = part.split('class="', 1)[1].split('"', 1)[0]
            eid = part.split('data-eid="', 1)[1].split('"', 1)[0]
            rows.append([section, classes, None, eid])
        elif part.startswith('span class="row-l">'):
            rows[-1][2] = part.split(">", 1)[1]
        elif part.startswith("/span>") and rows and rows[-1][2] == "":
            rows[-1][2] = part.split(">", 1)[1]
    return [tuple(row) for row in rows]


def _metered(first: dict, second: dict) -> dict:
    return {
        "kind": "smart", "poles": 2, "name": "Inlaw Suite", "deviceName": "Inlaw", "metered": True,
        "roles": first, "others": ["update.first"],
        "pair": [{"name": "Inlaw", "roles": second, "others": ["update.second"]}],
    }


def test_each_total_is_followed_by_both_poles() -> None:
    rows = [r for r in _rows(_sheet(_metered(_acc("a"), _acc("b")))) if r[0] == "energy"]
    expected = []
    for label, role in (
        ("today", "dailyconsumption"),
        ("today_import", "dailyimport"),
        ("lifetime", "consumption"),
        ("lifetime_import", "import"),
    ):
        expected += [
            ("energy", "row", label, f"sensor.a_{role}"),
            ("energy", "row row--sub", "first_pole", f"sensor.a_{role}"),
            ("energy", "row row--sub", "second_pole", f"sensor.b_{role}"),
        ]
    assert rows == expected


def test_a_pole_row_names_its_total_for_screen_readers() -> None:
    html = _sheet(_metered(_acc("a"), _acc("b")))
    assert '<span class="vh">today · </span>first_pole' in html
    assert '<span class="vh">lifetime · </span>second_pole' in html


def test_other_entities_lists_both_poles() -> None:
    others = [(r[2], r[3]) for r in _rows(_sheet(_metered(_acc("a"), _acc("b")))) if r[0] == "other_entities"]
    for pole, name in (("a", "first"), ("b", "second")):
        for eid in (f"sensor.{pole}_watts", f"sensor.{pole}_amps", f"sensor.{pole}_status", f"update.{name}"):
            assert (f"{name}_pole: {eid}", eid) in others
    # Each entity once, and energy stays with its totals.
    ids = [eid for _, eid in others]
    assert len(ids) == len(set(ids)) == 8


def test_a_total_that_is_missing_leaves_the_pole_named_in_full() -> None:
    rows = _rows(_sheet(_metered(_acc("a", without=("dailyConsumption",)), _acc("b"))))
    assert ("energy", "row", "today · second_pole", "sensor.b_dailyconsumption") in rows
    assert not any(r[3] == "sensor.a_dailyconsumption" for r in rows)


@pytest.mark.parametrize("extra", [{}, {"metered": True, "pair": []}])
def test_a_breaker_with_one_device_has_no_pole_rows(extra: dict) -> None:
    html = _sheet(
        {"kind": "smart", "poles": 1, "name": "Kitchen", "roles": _acc("k"), "others": ["update.k"], **extra}
    )
    assert "_pole" not in html and "row--sub" not in html
    assert [r[2] for r in _rows(html) if r[0] == "other_entities"] == ["update.k"]
