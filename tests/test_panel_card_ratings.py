"""The panel card draws a breaker's rating from what the user gave.

Leviton stores no rating for a standard breaker that Metering Accessories
meter, so the size comes from the integration's options (listed on the panel's
Cloud Connected entity as metered_breakers) or from the card's own
breaker_ratings, by position. The accessories are drawn as the one breaker they
meter.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

CARD = (Path(__file__).parent.parent / "custom_components" / "ldata" / "www" / "ldata-panel-card.js").read_text()
NODE = shutil.which("node") is not None


def _function(name: str) -> str:
    start = CARD.index(f"function {name}(")
    end = CARD.index("\n}\n", start) + 3
    return CARD[start:end]


def _node(script: str) -> list:
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout.strip().split("\n")
    return [json.loads(line) for line in out]


def test_the_given_rating_wins_for_every_breaker_drawn() -> None:
    """After the metered breakers are merged, so that it is by the breaker's own position."""
    merged = CARD.index("slots = mergeMetered(slots, ca.metered_breakers);")
    given = CARD.index("const given = givenRatings(cfg.breaker_ratings);")
    assert merged < given < CARD.index("if (given.has(s.position)) s.rating = given.get(s.position);")


def test_the_setting_is_kept_as_a_list_and_documented() -> None:
    assert "breaker_ratings: Array.isArray(config.breaker_ratings) ? config.breaker_ratings : []," in CARD
    assert re.search(r"^ \*   breaker_ratings:", CARD, re.M)


def test_the_card_remembers_what_it_needs_to_draw_a_metered_breaker_out_of_touch() -> None:
    assert re.search(r'const BREAKER_LAYOUT = \[[^\]]*"id"', CARD)
    assert re.search(r'const PANEL_LAYOUT = \[[^\]]*"metered_breakers"', CARD)


@pytest.mark.skipif(not NODE, reason="needs node")
def test_given_ratings_ignore_what_is_not_a_size() -> None:
    script = (
        "const numOrNull = (v) => { const n = Number(v);"
        ' return v === null || v === undefined || v === "" || !Number.isFinite(n) ? null : n; };\n'
        + _function("givenRatings")
        + "\nconst g = givenRatings(["
        '{breaker_position: 1, rating: 100}, {breaker_position: "3", rating: "60"},'
        "{breaker_position: 5, rating: 0}, {breaker_position: 7, rating: -20}, {breaker_position: 9},"
        '{rating: 30}, null, "x", {breaker_position: 11, rating: "abc"}]);'
        "\nconsole.log(JSON.stringify([...g]));"
        "\nconsole.log(JSON.stringify([...givenRatings(undefined)]));"
        "\nconsole.log(JSON.stringify([...givenRatings({})]));"
    )
    out = _node(script)
    assert out[0] == [[1, 100], [3, 60]]
    assert out[1] == [] and out[2] == []


MERGE = (
    "const numOrNull = (v) => { const n = Number(v);"
    ' return v === null || v === undefined || v === "" || !Number.isFinite(n) ? null : n; };\n'
    + (_function("mergeMetered") if NODE else "")
    + """
const acc = (id, position, extra = {}) => ({ kind: "smart", position, poles: 1, breakerId: id, name: "Inlaw Suite", gen1: true, rating: 125, roles: { watts: id }, others: [], ...extra });
const other = { kind: "smart", position: 3, poles: 1, breakerId: "SMART", name: "Kitchen", rating: 20 };
const dryer = { id: "DRYER", name: "Dryer", position: 5, poles: 2, accessories: ["MA-1", "MA-2"], rating: 30 };
const show = (list) => console.log(JSON.stringify(list.map((s) => [s.position, s.poles, s.name, s.rating, (s.pair || []).map((p) => p.breakerId), s.face || null])));
"""
)


@pytest.mark.skipif(not NODE, reason="needs node")
def test_two_accessories_become_one_two_pole_breaker_with_the_size_given() -> None:
    out = _node(
        MERGE
        + """
show(mergeMetered([other, acc("MA-2", 7), acc("MA-1", 5)], [dryer]));
show(mergeMetered([acc("MA-1", 5), acc("MA-2", 7), other], [{ ...dryer, rating: undefined }]));
show(mergeMetered([acc("MA-1", 5), acc("MA-2", 7)], [{ ...dryer, rating: 0 }]));
"""
    )

    # The first accessory carries the slot, at the breaker's position, plain
    # and, as an accessory can't be switched back on, without the OFF LED.
    assert sorted(out[0]) == [[3, 1, "Kitchen", 20, [], None], [5, 2, "Dryer", 30, ["MA-2"], "s1"]]
    # No size given: none is drawn, not the accessory's own 125 A.
    assert sorted(out[1]) == [[3, 1, "Kitchen", 20, [], None], [5, 2, "Dryer", None, ["MA-2"], "s1"]]
    assert out[2] == [[5, 2, "Dryer", None, ["MA-2"], "s1"]]


@pytest.mark.skipif(not NODE, reason="needs node")
def test_one_accessory_is_enough_and_a_missing_one_is_not_waited_for() -> None:
    out = _node(
        MERGE
        + """
show(mergeMetered([acc("MA-2", 7)], [dryer]));
show(mergeMetered([other], [dryer]));
show(mergeMetered([other, acc("MA-1", 5)], []));
show(mergeMetered([other, acc("MA-1", 5)], undefined));
show(mergeMetered([acc("MA-1", 5)], [{ ...dryer, poles: 1 }]));
show(mergeMetered([acc("MA-1", 5)], [{ name: "x", position: 5 }, null, { accessories: "MA-1" }]));
"""
    )

    assert out[0] == [[5, 2, "Dryer", 30, [], "s1"]]
    assert out[1] == [[3, 1, "Kitchen", 20, [], None]]
    assert out[2] == [[3, 1, "Kitchen", 20, [], None], [5, 1, "Inlaw Suite", 125, [], None]]
    assert out[3] == out[2]
    assert out[4] == [[5, 1, "Dryer", 30, [], "s1"]]
    assert out[5] == [[5, 1, "Inlaw Suite", 125, [], None]]


@pytest.mark.skipif(not NODE, reason="needs node")
def test_a_breaker_other_than_an_accessory_is_never_merged() -> None:
    out = _node(
        MERGE
        + """
const dumb = { kind: "dumb", position: 5, poles: 2, breakerId: "MA-1", name: "Spare" };
show(mergeMetered([dumb], [dryer]));
"""
    )

    assert out[0] == [[5, 2, "Spare", None, [], None]]
