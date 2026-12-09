"""The panel firmware-update entity follows how My Leviton reads an LWHEM (#132)."""

from unittest.mock import MagicMock

import pytest

from custom_components.ldata.ldata_service import (
    LDATAService,
    _is_newer_version,
    _panel_firmware_versions,
)
from custom_components.ldata.update import LDATAPanelFirmwareUpdateEntity


# The IotWhems record from the report: a first-generation LWHEM on 1.7.6 with
# 2.2.1 staged for more than 8 days.
REPORTED = {
    "id": "1000_0000_0001",
    "model": "LWHEM",
    "connected": True,
    "version": "1.7.6",
    "downloaded": "2.2.1",
    "versionBLE": "1.0.5",
    "downloadedBLE": "1.0.5",
    "otaStatus": 0,
    "otaStatusBLE": 0,
    "apply_ota": 1,
}


def _entity(panel: dict) -> LDATAPanelFirmwareUpdateEntity:
    coordinator = MagicMock()
    coordinator.user = "test-user"
    coordinator.data = {"panels": [panel]}
    coordinator.async_add_listener.return_value = MagicMock()
    installed, available = _panel_firmware_versions(panel)
    data = {
        "id": panel["id"],
        "name": "Test Panel",
        "model": "LWHEM",
        "serialNumber": panel["id"],
        "firmware": installed,
        "data": {
            **panel,
            "installed_firmware": installed,
            "available_firmware": available,
            "ota_status": panel.get("otaStatus"),
            "ota_status_ble": panel.get("otaStatusBLE"),
            "apply_ota": panel.get("apply_ota"),
        },
    }
    coordinator.data = {"panels": [data["data"] | {"serialNumber": panel["id"]}]}
    return LDATAPanelFirmwareUpdateEntity(coordinator, data)


def test_reported_record_offers_the_staged_version_and_is_idle():
    """Status 0 with a newer staged image is still an update, as before."""
    entity = _entity(REPORTED)
    assert entity.installed_version == "1.7.6"
    assert entity.latest_version == "2.2.1"
    assert entity.in_progress is False
    assert entity.extra_state_attributes["ota_status"] == "none"
    assert entity.extra_state_attributes["apply_ota"] == 1


@pytest.mark.parametrize("status", [3, 5, 6])
def test_downloading_or_applying_is_in_progress(status):
    assert _entity({**REPORTED, "otaStatus": status}).in_progress is True


@pytest.mark.parametrize("status", [0, 1, 2, 4, None])
def test_other_statuses_are_not_in_progress(status):
    assert _entity({**REPORTED, "otaStatus": status}).in_progress is False


def test_bluetooth_chip_download_counts():
    entity = _entity({**REPORTED, "otaStatusBLE": 3})
    assert entity.in_progress is True
    assert entity.extra_state_attributes["ota_status_ble"] == "downloading"


def test_offline_hub_offers_no_update():
    entity = _entity({**REPORTED, "connected": False})
    assert entity.latest_version == entity.installed_version == "1.7.6"


def test_unknown_status_is_shown_raw():
    assert _entity({**REPORTED, "otaStatus": 9}).extra_state_attributes["ota_status"] == 9


@pytest.mark.parametrize(
    ("installed", "downloaded", "available"),
    [
        ("2.2.2", "2.2.1", None),   # an older image left staged
        ("2.2.2", "2.2.2", None),   # the same
        ("2.2.2", "2.2.10", "2.2.10"),  # numeric, not text, comparison
        ("2.2", "2.2.0", None),
        ("1.7.6", "2.2.1", "2.2.1"),
        ("2.2.2", "", None),
        ("2.2.2", "0.0.0", None),
    ],
)
def test_staged_version_must_be_newer(installed, downloaded, available):
    panel = {"version": installed, "downloaded": downloaded}
    assert _panel_firmware_versions(panel)[1] == available


def test_ldata_panel_update_availability_is_unchanged():
    panel = {"packageVer": "1.0.0", "updateAvailability": "UPDATE", "updateVersion": "1.1.0"}
    assert _panel_firmware_versions(panel) == ("1.0.0", "1.1.0")


@pytest.mark.parametrize(
    ("candidate", "installed", "expected"),
    [("2.2.1", "1.7.6", True), ("1.7.6", "2.2.1", False), ("v2.0", "1.9.9", True), ("abc", "abc", False), ("abc", "1.0", True)],
)
def test_is_newer_version(candidate, installed, expected):
    assert _is_newer_version(candidate, installed) is expected


def test_listing_carries_the_ota_fields():
    service = LDATAService.__new__(LDATAService)
    fields = service._extract_panel_fields(REPORTED, "WHEMS")
    assert fields["ota_status"] == 0
    assert fields["apply_ota"] == 1
    assert fields["firmware_ble"] == "1.0.5"
    assert fields["available_firmware"] == "2.2.1"
