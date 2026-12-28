"""Sensor platform for UBPet Vacuum.

Version 0.1 is discovery-first: one sensor per device on the account,
with the device's full API record as attributes, so the real record
shape can be seen in Home Assistant before vacuum entities are built.
"""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import PERCENTAGE
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import UbpetCoordinator
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

_ID_KEYS = ("deviceId", "id", "deviceSn", "sn", "deviceNo")
_NAME_KEYS = ("deviceName", "name", "nickName", "deviceNickName")
_STATE_KEYS = ("state", "status", "workState", "onlineStatus", "online")


def _device_list(data: Any) -> list[dict[str, Any]]:
    """Normalise the device-list payload to a list of dicts."""
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if isinstance(data, dict):
        for key in ("devices", "list", "records", "deviceList"):
            value = data.get(key)
            if isinstance(value, list):
                return [d for d in value if isinstance(d, dict)]
    return []


def _first(device: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = device.get(key)
        if value not in (None, ""):
            return value
    return None


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up UBPet device sensors from a config entry."""
    coordinator: UbpetCoordinator = hass.data[DOMAIN][entry.entry_id]
    devices = _device_list(coordinator.data)
    _LOGGER.info("UBPet device list payload: %s", coordinator.data)
    entities: list[SensorEntity] = []
    for device in devices:
        entities.append(UbpetDeviceSensor(coordinator, device))
        entities.append(UbpetBatterySensor(coordinator, device))
    async_add_entities(entities)


class UbpetDeviceSensor(CoordinatorEntity[UbpetCoordinator], SensorEntity):
    """A sensor mirroring one device record from the UCSP account."""

    _attr_has_entity_name = True

    def __init__(
        self, coordinator: UbpetCoordinator, device: dict[str, Any]
    ) -> None:
        super().__init__(coordinator)
        self._device_id = str(_first(device, _ID_KEYS) or id(device))
        self._attr_unique_id = f"ubpet_{self._device_id}"
        self._attr_name = str(_first(device, _NAME_KEYS) or "UBPet device")

    @property
    def _device(self) -> dict[str, Any]:
        for device in _device_list(self.coordinator.data):
            if str(_first(device, _ID_KEYS) or id(device)) == self._device_id:
                return device
        return {}

    @property
    def native_value(self) -> Any:
        """Return a status-ish field from the record, if there is one."""
        value = _first(self._device, _STATE_KEYS)
        return value if value is not None else "connected"

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Expose the full raw device record for inspection."""
        return {"raw_device": self._device}


# BatteryStatus cluster report (endpoint 10, cluster 1004, attribute 0).
_STATE_BATTERY = (10, 1004, 0)


class UbpetBatterySensor(CoordinatorEntity[UbpetCoordinator], SensorEntity):
    """Battery level from the vacuum's MQTT BatteryStatus reports.

    Current Home Assistant removed battery reporting from vacuum
    entities (VacuumEntityFeature.BATTERY), so the level lives here
    as a proper battery sensor on the same device.
    """

    _attr_has_entity_name = True
    _attr_name = "Battery"
    _attr_device_class = SensorDeviceClass.BATTERY
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(
        self, coordinator: UbpetCoordinator, device: dict[str, Any]
    ) -> None:
        super().__init__(coordinator)
        self._device_id = str(_first(device, _ID_KEYS) or id(device))
        self._attr_unique_id = f"ubpet_{self._device_id}_battery"
        name = str(_first(device, _NAME_KEYS) or "UBPet vacuum")
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, self._device_id)},
            name=name,
            manufacturer="UBTECH",
            model="UBPet V10",
            sw_version=device.get("firmwareVersion"),
        )

    @property
    def _battery(self) -> dict[str, Any] | None:
        client = self.coordinator.mqtt_client
        if client is None:
            return None
        battery = client.state_snapshot().get(_STATE_BATTERY)
        return battery if isinstance(battery, dict) else None

    @property
    def available(self) -> bool:
        """Unavailable until a battery report has been decoded."""
        return super().available and self._battery is not None

    @property
    def native_value(self) -> int | None:
        """Return the battery percentage from the last report."""
        battery = self._battery
        if battery is not None:
            level = battery.get("level")
            if isinstance(level, int):
                return level
        return None
