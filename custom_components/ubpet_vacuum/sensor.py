"""Sensor platform for UBPet Vacuum.

Version 0.1 is discovery-first: one sensor per device on the account,
with the device's full API record as attributes, so the real record
shape can be seen in Home Assistant before vacuum entities are built.
"""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components.sensor import SensorEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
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
    async_add_entities(
        UbpetDeviceSensor(coordinator, device) for device in devices
    )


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
