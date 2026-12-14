"""The LWHEM update entity shows whether Leviton has recalled the cloud's firmware (#132)."""

from unittest.mock import MagicMock

import pytest

from custom_components.ldata.const import (
    FIRMWARE_RECALL_REFRESH_INTERVAL,
    FIRMWARE_RECALL_RETRY_INTERVAL,
)
from custom_components.ldata.ldata_service import LDATAAuthError, LDATAService
from custom_components.ldata.update import LDATAPanelFirmwareUpdateEntity

PANEL = "1000_ABCD_0001"

# The record My Leviton reads for an LWHEM (fields that matter here).
RECORD = {"enabled": True, "lcsRoleId": None, "model": "AZ", "recalled": True, "version": "2.2.2"}


def _response(payload, status=200):
    response = MagicMock(status_code=status)
    response.json.return_value = payload
    return response


def _service(monkeypatch, *, model="LWHEM", panel_type="WHEMS", firmware=None, status=200) -> LDATAService:
    service = LDATAService("", "", None)
    service.auth_token = "token"
    service.residence_id_list = ["res-1"]
    service.status_data = {
        "panels": [{"id": PANEL, "name": "Main", "panel_type": panel_type, "model": model, "connected": True}],
    }
    service.session = MagicMock()
    service.firmware_calls = []

    def get(url, **kwargs):
        if url.endswith("/LcsApps/getFirmware"):
            service.firmware_calls.append(kwargs["params"])
            return _response([firmware] if isinstance(firmware, dict) else firmware, status)
        return _response([{"id": PANEL, "connected": True}])

    service.session.get.side_effect = get
    return service


def _poll(service) -> bool:
    return service.merge_panel_status(service.fetch_panel_status())


def test_the_app_s_request_is_made_for_each_lwhem(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD)
    assert _poll(service) is True
    assert service.firmware_calls == [
        {
            "appId": "LWHEM",
            "model": "AZ",
            "serial": PANEL,
            "modelType": "IotWhem",
            "data": '{"condensed":false}',
        }
    ]
    panel = service.status_data["panels"][0]
    assert panel["cloud_firmware"] == "2.2.2"
    assert panel["cloud_firmware_recalled"] is True


@pytest.mark.parametrize("recalled", [None, False])
def test_a_record_that_is_not_recalled(monkeypatch, recalled):
    service = _service(monkeypatch, firmware={**RECORD, "recalled": recalled})
    _poll(service)
    assert service.status_data["panels"][0]["cloud_firmware_recalled"] is False


def test_it_is_read_once_per_interval(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD)
    _poll(service)
    _poll(service)
    assert len(service.firmware_calls) == 1
    service._firmware_recall_due[PANEL] -= FIRMWARE_RECALL_REFRESH_INTERVAL
    _poll(service)
    assert len(service.firmware_calls) == 2


def test_a_failed_read_keeps_the_cached_value_and_retries_sooner(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD)
    _poll(service)
    service._firmware_recall_due[PANEL] = 0.0
    service.session.get.side_effect = lambda url, **kw: (
        _response([], 500) if url.endswith("getFirmware") else _response([{"id": PANEL, "connected": True}])
    )
    _poll(service)
    assert service.status_data["panels"][0]["cloud_firmware_recalled"] is True
    assert service._firmware_recall_due[PANEL] > 0
    import time
    assert service._firmware_recall_due[PANEL] - time.monotonic() <= FIRMWARE_RECALL_RETRY_INTERVAL


def test_a_read_that_raises_does_not_fail_the_poll(monkeypatch):
    import requests

    service = _service(monkeypatch, firmware=RECORD)
    original = service.session.get.side_effect

    def get(url, **kwargs):
        if url.endswith("getFirmware"):
            raise requests.exceptions.Timeout("slow")
        return original(url, **kwargs)

    service.session.get.side_effect = get
    assert service.fetch_panel_status() is not None


@pytest.mark.parametrize("firmware", [[], [None], "x", {}])
def test_no_record_sets_nothing(monkeypatch, firmware):
    service = _service(monkeypatch)
    service.session.get.side_effect = lambda url, **kw: (
        _response(firmware) if url.endswith("getFirmware") else _response([{"id": PANEL, "connected": True}])
    )
    _poll(service)
    assert "cloud_firmware_recalled" not in service.status_data["panels"][0]


@pytest.mark.parametrize(("model", "panel_type"), [("LWHEM", "LDATA"), ("LWHEM-2", "WHEMS"), (None, "WHEMS")])
def test_only_lwhem_hubs_are_read(monkeypatch, model, panel_type):
    service = _service(monkeypatch, model=model, panel_type=panel_type, firmware=RECORD)
    _poll(service)
    assert service.firmware_calls == []


def test_an_expired_token_is_reported(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD, status=401)
    with pytest.raises(LDATAAuthError):
        service.fetch_panel_status()


def test_it_applies_although_the_websocket_updated_the_panel_meanwhile(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD)
    fetched = service.fetch_panel_status()
    service._update_from_websocket(
        {"modelName": "IotWhem", "modelId": PANEL, "data": {"id": PANEL, "connected": True, "rssi": -50}}
    )
    service.merge_panel_status(fetched)
    assert service.status_data["panels"][0]["cloud_firmware_recalled"] is True


def test_nothing_changes_when_the_values_do_not(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD)
    _poll(service)
    service._firmware_recall_due[PANEL] = 0.0
    assert _poll(service) is False


# ── the entity ──────────────────────────────────────────────────────────

def _entity(**over) -> LDATAPanelFirmwareUpdateEntity:
    panel = {
        "id": PANEL, "serialNumber": PANEL, "connected": True,
        "installed_firmware": "1.7.6", "firmware": "1.7.6", "available_firmware": "2.2.1",
        "cloud_firmware": "2.2.2", "cloud_firmware_recalled": True, **over,
    }
    coordinator = MagicMock()
    coordinator.user = "test-user"
    coordinator.data = {"panels": [panel]}
    coordinator.async_add_listener.return_value = MagicMock()
    return LDATAPanelFirmwareUpdateEntity(
        coordinator,
        {"id": PANEL, "name": "Main", "model": "LWHEM", "serialNumber": PANEL, "firmware": "1.7.6", "data": panel},
    )


def test_a_staged_update_is_not_offered_while_the_cloud_firmware_is_recalled():
    entity = _entity()
    assert entity.latest_version == "1.7.6"
    assert entity.state == "off"
    assert entity.extra_state_attributes["staged_firmware"] == "2.2.1"
    assert entity.extra_state_attributes["cloud_firmware"] == "2.2.2"
    assert entity.extra_state_attributes["cloud_firmware_recalled"] is True
    for part in ("2.2.1", "2.2.2", "recalled", "not offered"):
        assert part in entity.release_summary
    assert len(entity.release_summary) <= 255  # Home Assistant cuts it there.


@pytest.mark.parametrize("key", ["ota_status", "ota_status_ble"])
@pytest.mark.parametrize("status", [3, 5, 6])
def test_a_recalled_update_the_hub_is_busy_with_is_still_shown(key, status):
    entity = _entity(**{key: status})
    assert entity.latest_version == "2.2.1"
    assert entity.state == "on"
    assert entity.in_progress is True
    assert "recalled" in entity.release_summary and "not offered" not in entity.release_summary


@pytest.mark.parametrize("status", [0, 1, 2, 4])
def test_a_recalled_update_the_hub_is_not_busy_with_is_hidden(status):
    assert _entity(ota_status=status).latest_version == "1.7.6"


@pytest.mark.parametrize("recalled", [False, None])
def test_the_staged_update_is_offered_when_not_known_to_be_recalled(recalled):
    entity = _entity(cloud_firmware_recalled=recalled)
    assert entity.latest_version == "2.2.1"
    assert entity.state == "on"


def test_not_recalled_says_nothing_but_keeps_the_attribute():
    entity = _entity(cloud_firmware_recalled=False)
    assert entity.release_summary is None
    assert entity.extra_state_attributes["cloud_firmware_recalled"] is False


def test_no_release_summary_without_an_update():
    assert _entity(available_firmware=None).release_summary is None


def test_unread_record_adds_no_attributes():
    entity = _entity(cloud_firmware=None, cloud_firmware_recalled=None)
    assert "cloud_firmware_recalled" not in entity.extra_state_attributes
    assert entity.release_summary is None


# ── setup and full refreshes ────────────────────────────────────────────

def _parsed():
    return [{"id": PANEL, "panel_type": "WHEMS", "model": "LWHEM"}]


def test_freshly_parsed_panels_get_the_record_and_keep_it(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD)
    first, again = _parsed(), _parsed()
    service._add_firmware_recall(first)
    service._add_firmware_recall(again)
    assert first[0]["cloud_firmware_recalled"] is True
    assert again[0]["cloud_firmware_recalled"] is True
    assert len(service.firmware_calls) == 1


def test_a_refused_read_does_not_fail_the_refresh(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD, status=401)
    panels = _parsed()
    service._add_firmware_recall(panels)
    assert "cloud_firmware_recalled" not in panels[0]


def test_status_publishes_panels_with_the_record(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD)
    service.account_id = "account"
    monkeypatch.setattr(service, "refresh_auth", lambda: True)
    monkeypatch.setattr(service, "get_ldata_panels", lambda toggle: [])
    monkeypatch.setattr(
        service, "get_iotWhemsPanels",
        lambda toggle: [{"id": PANEL, "name": "Main", "model": "LWHEM", "version": "1.7.6", "downloaded": "2.2.1"}],
    )
    panel = service.status(False)["panels"][0]
    assert panel["available_firmware"] == "2.2.1"
    assert panel["cloud_firmware_recalled"] is True


def test_a_record_the_cloud_no_longer_lists_clears_the_flag(monkeypatch):
    service = _service(monkeypatch, firmware=RECORD)
    _poll(service)
    service._firmware_recall_due[PANEL] = 0.0
    service.session.get.side_effect = lambda url, **kw: (
        _response([]) if url.endswith("getFirmware") else _response([{"id": PANEL, "connected": True}])
    )
    _poll(service)
    assert service.status_data["panels"][0]["cloud_firmware_recalled"] is None
