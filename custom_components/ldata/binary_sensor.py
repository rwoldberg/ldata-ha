"""Defines a binary sensor for an LDATA entity."""

import logging
from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.entity import EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .breaker_ratings import rating_of
from .const import DECORA_MODELS_GFCI, DOMAIN, ENABLE_DECORA, ENABLE_DECORA_DEFAULT, LOGGER_NAME, PANEL_LOAD
from .decora_entity import DecoraEntity, add_entities_grouped_by_decora_room
from .display_options import display_values
from .ldata_base_entity import (
    PanelOnlineMixin,
    add_entities_grouped_by_panel,
    find_panel,
    is_breaker_on,
)
from .ldata_entity import LDATAEntity
from .sub_panels import (
    PANEL_SUB,
    feed_ratings,
    feeder_rating,
    feeds_of,
    main_breaker_ratings,
    panel_device,
    panel_types,
    sub_panel_feeds,
)

_LOGGER = logging.getLogger(LOGGER_NAME)


async def async_setup_entry(
    hass: HomeAssistant,
    config_entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Add the binary sensor for the breakers and panels."""

    entry = hass.data[DOMAIN][config_entry.entry_id]
    sensors_to_add = []

    if "breakers" in entry.data:
        for breaker_id in entry.data["breakers"]:
            breaker_data = entry.data["breakers"][breaker_id]
            sensors_to_add.append(LDATABinarySensor(entry, breaker_data))
            sensors_to_add.append(LDATABreakerOverCurrentSensor(entry, breaker_data))
            sensors_to_add.append(LDATABreakerOverVoltageSensor(entry, breaker_data))
            sensors_to_add.append(LDATABreakerUnderVoltageSensor(entry, breaker_data))

    if "panels" in entry.data:
        for panel_data in entry.data["panels"]:
            sensors_to_add.append(LdataCloudConnectedSensor(entry, panel_data))
            sensors_to_add.append(LDATAPanelOverVoltageSensor(entry, panel_data))
            sensors_to_add.append(LDATAPanelUnderVoltageSensor(entry, panel_data))

    add_entities_grouped_by_panel(config_entry, async_add_entities, sensors_to_add)

    # Decora Smart Wi-Fi device connectivity sensors
    enable_decora = config_entry.options.get(
        ENABLE_DECORA,
        config_entry.data.get(ENABLE_DECORA, ENABLE_DECORA_DEFAULT),
    )
    if enable_decora:
        decora_entities = []
        for dev_id, dev_data in entry.data.get("decora_devices", {}).items():
            decora_entities.append(DecoraConnectedSensor(entry, dev_data))
            if dev_data.get("model") in DECORA_MODELS_GFCI:
                decora_entities.append(DecoraGFCIFaultSensor(entry, dev_data))

        add_entities_grouped_by_decora_room(config_entry, async_add_entities, decora_entities)


class LDATABinarySensor(PanelOnlineMixin, LDATAEntity, BinarySensorEntity):
    """LDATA binary sensor class."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, data) -> None:
        """Init LDATABinarySensor."""
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        # `data` is the same breaker dict entry the coordinator already holds
        # at construction time (see async_setup_entry) — use it directly
        # instead of re-indexing coordinator.data["breakers"], which would
        # raise KeyError if this breaker ever briefly dropped out of the
        # coordinator's cache between setup and entity construction.
        self._state = is_breaker_on(data)
        # Subscribe to updates.

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            if breakers := self.coordinator.data["breakers"]:
                if new_data := breakers[self.breaker_data["id"]]:
                    self._state = is_breaker_on(new_data)
        except (KeyError, TypeError, AttributeError):
            self._state = None
        self.async_write_ha_state()

    def _current_breaker_data(self) -> dict:
        """Return this breaker's latest coordinator data, or {} if absent."""
        try:
            return self.coordinator.data["breakers"][self.breaker_data["id"]] or {}
        except (KeyError, TypeError, AttributeError):
            return {}

    @property
    def extra_state_attributes(self) -> dict[str, str]:
        """Returns the extra attributes for the breaker."""
        attributes = super().extra_state_attributes
        # Read device metadata from the coordinator's current breaker data so
        # it follows changes such as a breaker firmware update without a
        # reload; fall back to the setup-time data if the breaker is missing.
        current = self._current_breaker_data()
        attributes["id"] = self.breaker_data["id"]
        attributes["rating"] = current.get("rating", self.breaker_data["rating"])
        attributes["position"] = self.breaker_data["position"]
        attributes["model"] = current.get("model", self.breaker_data["model"])
        attributes["poles"] = self.breaker_data["poles"]
        attributes["serialNumber"] = current.get(
            "serialNumber", self.breaker_data["serialNumber"]
        )
        attributes["hardware"] = current.get("hardware", self.breaker_data["hardware"])
        attributes["firmware"] = current.get("firmware", self.breaker_data["firmware"])
        attributes["panel_id"] = self.breaker_data["panel_id"]
        # Gen2 breakers can be reset remotely; Gen1 breakers report False and
        # must be reset by hand at the panel (frontend code uses this to warn
        # before a remote "on" that won't actually do anything on Gen1).
        attributes["canRemoteOn"] = current.get(
            "canRemoteOn", self.breaker_data.get("canRemoteOn", False)
        )

        return attributes

    @property
    def is_on(self) -> bool | None:
        """Returns true if the breaker is on."""
        return self._state

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        return "Status"

class LdataCloudConnectedSensor(LDATAEntity, BinarySensorEntity):
    """LDATA Cloud Connection binary sensor for a specific panel."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, data) -> None:
        """Init LdataCloudConnectedSensor."""
        super().__init__(data=data, coordinator=coordinator)
        self.panel_data = data
        self._state = None
        self._consecutive_update_failures = 0
        
        self._update_state() # Set initial state
        # Subscribe to updates.

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        self._update_state()
        self.async_write_ha_state()

    def _update_state(self):
        """Update the internal state of the sensor."""
        try:
            panel = find_panel(self.coordinator, self.panel_data["id"])
            if panel is not None:
                self._state = panel["connected"]
                self._consecutive_update_failures = 0  # Reset failure count
                return

            # Only set to None after multiple failures to prevent flickering
            self._consecutive_update_failures += 1
            if self._consecutive_update_failures > 5:
                self._state = None
            # Else: keep the last known self._state

        except (KeyError, TypeError, AttributeError):
            self._state = None

    @property
    def is_on(self) -> bool | None:
        """Returns true if the panel is connected to the cloud."""
        return self._state

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the LDATA device's name."""
        return "Cloud Connected"

    @property
    def icon(self) -> str:
        """Return the icon to use in the frontend."""
        return "mdi:cloud-check" if self.is_on else "mdi:cloud-off-outline"

    @property
    def extra_state_attributes(self) -> dict[str, str]:
        """Returns the panel's physical mounting orientation and slot count.

        These don't change at runtime, so they're read once from the panel
        data captured at entity construction rather than re-looked-up on
        every coordinator update.
        """
        attributes = super().extra_state_attributes
        attributes["orientation"] = self.panel_data.get("orientation", 0)
        attributes["panel_size"] = self.panel_data.get("panel_size")
        attributes["dumb_breakers"] = self.panel_data.get("dumb_breakers", [])
        attributes["metered_breakers"] = self._metered_breakers()
        attributes["sub_panels"], attributes["fed_from"] = self._feeds()
        capacity, kind = self._load_capacity()
        if capacity is not None:
            attributes["load_capacity"] = capacity
        attributes["panel_type"] = kind
        # How the card shows the panel's load (see display_options.py).
        entry = getattr(self.coordinator, "config_entry", None)
        attributes[PANEL_LOAD] = display_values(entry.options if entry is not None else {})[PANEL_LOAD]
        return attributes

    def _metered_breakers(self) -> list[dict[str, Any]]:
        """Return this panel's standard breakers that Metering Accessories meter.

        The accessories are breakers of their own, each with its own device,
        and Leviton keeps no rating for the breaker they meter; the user gives
        it in the integration's options (see breaker_ratings.py). The panel
        card draws each of these breakers as one, in place of its accessories,
        with the size given, so it reads them here like dumb_breakers.
        """
        entry = getattr(self.coordinator, "config_entry", None)
        options = entry.options if entry is not None else {}
        panel_id = self.panel_data.get("id")
        metered = []
        for breaker in self.panel_data.get("metered_breakers", []):
            item = dict(breaker)
            rating = rating_of(options, panel_id, breaker.get("position"))
            if rating is not None:
                item["rating"] = rating
            metered.append(item)
        return metered

    def _load_capacity(self) -> tuple[float | None, str]:
        """Return this panel's load capacity, if the user gave one, and its type.

        Leviton reports neither; they are set in the integration's options
        (see sub_panels.py). The capacity is a main panel's main breaker
        rating, or the rating of what feeds a sub-panel. The type is "main",
        "main_hidden" for a main panel whose main breaker isn't drawn, or
        "sub", which a load center is until the user says otherwise. The
        panel card reads them here, so the sidebar page and every dashboard
        card without a load_capacity of its own show how much of that
        capacity the load center uses, and draw a main panel's main breaker,
        next to positions 1 and 2 whichever way up Leviton reports the panel.
        """
        entry = getattr(self.coordinator, "config_entry", None)
        if entry is None:
            return None, PANEL_SUB
        panel_id = self.panel_data.get("id")
        return (
            main_breaker_ratings(entry.options).get(panel_id),
            panel_types(entry.options).get(panel_id, PANEL_SUB),
        )

    def _feeds(self) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        """Return this panel's breakers that feed another load center, and what feeds it.

        Set by the user in the integration's options (see sub_panels.py). The
        panel card reads both here, as it does dumb_breakers: the first to show
        a sub-panel's load on the breaker that feeds it, the second, with the
        feeding breaker's size, to show how much of that breaker a sub-panel
        uses.

        Runs on every update of this entity, so the options are read once and
        nothing more is done when no sub-panel is set.
        """
        entry = getattr(self.coordinator, "config_entry", None)
        if self.hass is None or entry is None:
            return [], None
        options = entry.options
        feeds = sub_panel_feeds(options)
        if not feeds:
            return [], None
        ratings = feed_ratings(options, feeds)
        data = getattr(self.coordinator, "data", None)
        dev_reg = dr.async_get(self.hass)
        panel_id = self.panel_data.get("id")

        def rated(link: dict[str, Any], sub_id: str) -> dict[str, Any]:
            rating = feeder_rating(options, data, sub_id, feeds=feeds, ratings=ratings)
            if rating is not None:
                link["rating"] = rating
            return link

        linked = []
        for position, sub_id in feeds_of(options, panel_id, feeds):
            device = panel_device(dev_reg, entry, sub_id)
            if device is not None:
                linked.append(rated({"position": position, "device_id": device.id}, sub_id))
        fed = None
        feed = feeds.get(panel_id)
        if feed is not None and (device := panel_device(dev_reg, entry, feed[0])) is not None:
            fed = rated({"device_id": device.id, "position": feed[1]}, panel_id)
        return linked, fed


# ── Panel alarm sensors ──────────────────────────────────────────────


class _PanelAlarmSensor(PanelOnlineMixin, LDATAEntity, BinarySensorEntity):
    """Base for panel-level alarm binary sensors (over/under voltage).

    Subclasses set _data_key/_threshold_key/_name_suffix/_unique_id_suffix.
    """

    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _data_key: str
    _threshold_key: str
    _name_suffix: str
    _unique_id_suffix: str

    def __init__(self, coordinator, data) -> None:
        """Init sensor."""
        super().__init__(data=data, coordinator=coordinator)
        self.panel_data = data
        self._state = data.get(self._data_key, False)
        self._threshold = data.get(self._threshold_key)

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            panel = find_panel(self.coordinator, self.panel_data["id"])
            if panel is not None:
                self._state = panel.get(self._data_key, False)
                self._threshold = panel.get(self._threshold_key)
        except (KeyError, TypeError):
            pass
        self.async_write_ha_state()

    @property
    def is_on(self) -> bool | None:
        """Return True if the alarm is active."""
        return self._state

    @property
    def name_suffix(self) -> str | None:
        return self._name_suffix

    @property
    def unique_id_suffix(self) -> str | None:
        return self._unique_id_suffix

    @property
    def extra_state_attributes(self) -> dict[str, str]:
        attributes = super().extra_state_attributes
        if self._threshold is not None:
            attributes["threshold_v"] = self._threshold
        return attributes

    @property
    def icon(self) -> str:
        return "mdi:flash-alert" if self.is_on else "mdi:flash-outline"


class LDATAPanelOverVoltageSensor(_PanelAlarmSensor):
    """Panel over-voltage alarm."""

    _data_key = "overVoltage"
    _threshold_key = "overVoltageThreshold"
    _name_suffix = "Over Voltage"
    _unique_id_suffix = "over_voltage"


class LDATAPanelUnderVoltageSensor(_PanelAlarmSensor):
    """Panel under-voltage alarm."""

    _data_key = "underVoltage"
    _threshold_key = "underVoltageThreshold"
    _name_suffix = "Under Voltage"
    _unique_id_suffix = "under_voltage"


# ── Breaker alarm sensors ────────────────────────────────────────────


class _BreakerAlarmSensor(PanelOnlineMixin, LDATAEntity, BinarySensorEntity):
    """Base for breaker-level current and voltage alarm binary sensors.

    Subclasses set _data_key/_name_suffix/_unique_id_suffix/_icon_off.
    """

    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _data_key: str
    _name_suffix: str
    _unique_id_suffix: str
    _icon_off: str = "mdi:flash-outline"

    def __init__(self, coordinator, data) -> None:
        """Init sensor."""
        super().__init__(data=data, coordinator=coordinator)
        self.breaker_data = data
        self._state = data.get(self._data_key, False)

    @callback
    def _state_update(self):
        """Call when the coordinator has an update."""
        try:
            if breakers := self.coordinator.data.get("breakers"):
                if new_data := breakers.get(self.breaker_data["id"]):
                    self._state = new_data.get(self._data_key, False)
        except (KeyError, TypeError):
            pass
        self.async_write_ha_state()

    @property
    def is_on(self) -> bool | None:
        """Return True if the alarm is active."""
        return self._state

    @property
    def name_suffix(self) -> str | None:
        return self._name_suffix

    @property
    def unique_id_suffix(self) -> str | None:
        return self._unique_id_suffix

    @property
    def icon(self) -> str:
        return "mdi:flash-alert" if self.is_on else self._icon_off


class LDATABreakerOverCurrentSensor(_BreakerAlarmSensor):
    """Breaker over-current alarm."""

    _data_key = "overCurrent"
    _name_suffix = "Over Current"
    _unique_id_suffix = "over_current"
    _icon_off = "mdi:current-ac"


class LDATABreakerOverVoltageSensor(_BreakerAlarmSensor):
    """Breaker over-voltage alarm previously omitted from entity setup."""

    _data_key = "overVoltage"
    _name_suffix = "Over Voltage"
    _unique_id_suffix = "over_voltage"


class LDATABreakerUnderVoltageSensor(_BreakerAlarmSensor):
    """Breaker under-voltage alarm."""

    _data_key = "underVoltage"
    _name_suffix = "Under Voltage"
    _unique_id_suffix = "under_voltage"
    _icon_off = "mdi:flash-outline"


# ── Decora Smart Wi-Fi device sensors ──────────────────────────────────


class DecoraConnectedSensor(DecoraEntity, BinarySensorEntity):
    """Connectivity binary sensor for a Decora Smart Wi-Fi device."""

    def __init__(self, coordinator, data) -> None:
        """Init DecoraConnectedSensor."""
        super().__init__(data=data, coordinator=coordinator)
        self._state = data.get("connected", False)

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        device = self._get_device_data()
        if device:
            self._state = device.get("connected", False)
        self.async_write_ha_state()

    @property
    def is_on(self) -> bool | None:
        """Returns true if the device is connected."""
        return self._state

    @property
    def name_suffix(self) -> str | None:
        """Suffix to append to the device's name."""
        return "Connected"

    @property
    def unique_id_suffix(self) -> str | None:
        """Return the unique id suffix."""
        return "connected"

    @property
    def icon(self) -> str:
        """Return the icon to use in the frontend."""
        return "mdi:wifi" if self.is_on else "mdi:wifi-off"

    @property
    def available(self) -> bool:
        """Always available since this sensor reports connectivity itself."""
        return self.coordinator.last_update_success


GFCI_STATUS_PROTECTED = ""


class DecoraGFCIFaultSensor(DecoraEntity, BinarySensorEntity):
    """GFCI fault detection binary sensor for D2GF1/D2GF2."""

    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    def __init__(self, coordinator, data) -> None:
        """Init DecoraGFCIFaultSensor."""
        super().__init__(data=data, coordinator=coordinator)
        fault = data.get("fault", "")
        self._state = fault is not None and fault != GFCI_STATUS_PROTECTED

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        device = self._get_device_data()
        if device:
            fault = device.get("fault", "")
            self._state = fault is not None and fault != GFCI_STATUS_PROTECTED
        self.async_write_ha_state()

    @property
    def is_on(self) -> bool | None:
        """Returns true if a GFCI fault is detected."""
        return self._state

    @property
    def name_suffix(self) -> str | None:
        return "Fault Detected"

    @property
    def unique_id_suffix(self) -> str | None:
        return "fault"