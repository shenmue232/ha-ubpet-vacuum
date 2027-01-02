"""Camera platform: static UBPet map image (v0.6).

Renders the latest saved map's occupancy grid locally. Signed
resource URLs are fetched server-side by the coordinator and never
exposed as attributes.
"""

from __future__ import annotations

from typing import Any

from homeassistant.components.camera import Camera
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import UbpetCoordinator
from .const import DOMAIN
from .sensor import _ID_KEYS, _NAME_KEYS, _device_list, _first


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: UbpetCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities(
        UbpetMapCamera(coordinator, device)
        for device in _device_list(coordinator.data)
    )


class UbpetMapCamera(CoordinatorEntity[UbpetCoordinator], Camera):
    """Latest saved map for one vacuum."""

    _attr_has_entity_name = True
    _attr_name = "Map"
    _attr_icon = "mdi:floor-plan"

    def __init__(
        self, coordinator: UbpetCoordinator, device: dict[str, Any]
    ) -> None:
        super().__init__(coordinator)
        Camera.__init__(self)
        self._device_id = str(_first(device, _ID_KEYS) or id(device))
        self._attr_unique_id = f"ubpet_{self._device_id}_map"
        name = str(_first(device, _NAME_KEYS) or "UBPet vacuum")
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, self._device_id)},
            name=name,
            manufacturer="UBTECH",
            model="UBPet V10",
            sw_version=device.get("firmwareVersion"),
        )

    @property
    def available(self) -> bool:
        return super().available and bool(
            (self.coordinator.map_data or {}).get("png")
        )

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        data = self.coordinator.map_data or {}
        attrs: dict[str, Any] = {}
        for key in ("map_name", "map_id", "map_unique_id", "version",
                    "updated", "width", "height", "rooms", "dock",
                    "map_count"):
            if data.get(key) is not None:
                attrs[key] = data[key]
        return attrs

    async def async_camera_image(
        self, width: int | None = None, height: int | None = None
    ) -> bytes | None:
        return (self.coordinator.map_data or {}).get("png")
