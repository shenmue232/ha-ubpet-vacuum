"""Vacuum platform for UBPet Vacuum.

One StateVacuumEntity per device, driven by the coordinator's MQTT
client: state and battery come from the decoded cluster reports, and
the start/pause/stop/return-home services publish the matching
cluster invokes. See mqtt_client.py / proto.py for the protocol.
"""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components.vacuum import (
    StateVacuumEntity,
    VacuumActivity,
    VacuumEntityFeature,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import UbpetCoordinator
from .const import DOMAIN
from .mqtt_client import UbpetMqttClient
from .sensor import _ID_KEYS, _NAME_KEYS, _device_list, _first

_LOGGER = logging.getLogger(__name__)

# GlobalState (cluster 1000, attribute 0).
GLOBAL_CLEANING = 1
GLOBAL_RETURNING_TO_DOCK = 2

# CleaningState (cluster 1002, attribute 0).
CLEANING_IDLE = 0
CLEANING_WORKING = 1
CLEANING_PAUSED = 2
CLEANING_STOPPED = 3
CLEANING_COMPLETED = 4

STATE_GLOBAL = (10, 1000, 0)
STATE_MALFUNCTIONS = (10, 1001, 0)
STATE_CLEANING = (10, 1002, 0)
STATE_NAVIGATION = (10, 1003, 0)
STATE_BATTERY = (10, 1004, 0)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up UBPet vacuum entities from a config entry."""
    coordinator: UbpetCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities(
        UbpetVacuum(coordinator, device)
        for device in _device_list(coordinator.data)
    )


class UbpetVacuum(CoordinatorEntity[UbpetCoordinator], StateVacuumEntity):
    """A UBPet vacuum controlled over UBTECH's MQTT broker."""

    _attr_has_entity_name = True
    _attr_name = None
    _attr_supported_features = (
        VacuumEntityFeature.START
        | VacuumEntityFeature.PAUSE
        | VacuumEntityFeature.STOP
        | VacuumEntityFeature.RETURN_HOME
        | VacuumEntityFeature.BATTERY
        | VacuumEntityFeature.STATE
    )

    def __init__(
        self, coordinator: UbpetCoordinator, device: dict[str, Any]
    ) -> None:
        super().__init__(coordinator)
        self._device_id = str(_first(device, _ID_KEYS) or id(device))
        self._attr_unique_id = f"ubpet_{self._device_id}_vacuum"
        name = str(_first(device, _NAME_KEYS) or "UBPet vacuum")
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, self._device_id)},
            name=name,
            manufacturer="UBTECH",
            model="UBPet V10",
            sw_version=device.get("firmwareVersion"),
        )

    # -- state plumbing ---------------------------------------------------

    @property
    def _client(self) -> UbpetMqttClient | None:
        return self.coordinator.mqtt_client

    @property
    def _mqtt_state(self) -> dict[tuple[int, int, int], Any]:
        client = self._client
        return client.state_snapshot() if client is not None else {}

    @property
    def available(self) -> bool:
        """Unavailable until the first MQTT report has been decoded."""
        client = self._client
        return (
            super().available
            and client is not None
            and client.connected
            and client.has_state
        )

    @property
    def activity(self) -> VacuumActivity | None:
        """Map the cluster states onto HA's vacuum activity.

        Cleaning state wins, with two refinements from the protocol
        report: the global state's RETURNING_TO_DOCK means the
        vacuum is on its way back to the dock, and a non-empty
        malfunctions list means it needs attention. An idle/stopped/
        completed vacuum counts as docked only when the battery
        report says it is charging or full.
        """
        state = self._mqtt_state
        malfunctions = state.get(STATE_MALFUNCTIONS)
        if isinstance(malfunctions, list) and malfunctions:
            return VacuumActivity.ERROR

        cleaning = state.get(STATE_CLEANING)
        global_state = state.get(STATE_GLOBAL)
        if cleaning == CLEANING_WORKING:
            return VacuumActivity.CLEANING
        if cleaning == CLEANING_PAUSED:
            return VacuumActivity.PAUSED
        if global_state == GLOBAL_RETURNING_TO_DOCK:
            return VacuumActivity.RETURNING
        if cleaning in (CLEANING_IDLE, CLEANING_STOPPED, CLEANING_COMPLETED):
            battery = state.get(STATE_BATTERY)
            if isinstance(battery, dict) and (
                battery.get("is_charging") or battery.get("is_full")
            ):
                return VacuumActivity.DOCKED
            return VacuumActivity.IDLE
        if global_state == GLOBAL_CLEANING:
            return VacuumActivity.CLEANING
        if state:
            return VacuumActivity.IDLE
        return None

    @property
    def battery_level(self) -> int | None:
        """Return the battery level from the BatteryStatus report."""
        battery = self._mqtt_state.get(STATE_BATTERY)
        if isinstance(battery, dict):
            level = battery.get("level")
            if isinstance(level, int):
                return level
        return None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Expose the raw cluster picture for debugging."""
        state = self._mqtt_state
        attrs: dict[str, Any] = {}
        battery = state.get(STATE_BATTERY)
        if isinstance(battery, dict):
            attrs["battery_charging"] = bool(battery.get("is_charging"))
            attrs["battery_full"] = bool(battery.get("is_full"))
        if isinstance(state.get(STATE_CLEANING), int):
            attrs["cleaning_state"] = state[STATE_CLEANING]
        if isinstance(state.get(STATE_GLOBAL), int):
            attrs["global_state"] = state[STATE_GLOBAL]
        if isinstance(state.get(STATE_NAVIGATION), int):
            attrs["navigation_state"] = state[STATE_NAVIGATION]
        malfunctions = state.get(STATE_MALFUNCTIONS)
        if isinstance(malfunctions, list):
            attrs["malfunctions"] = malfunctions
        client = self._client
        if client is not None and client.map_id:
            attrs["map_id"] = client.map_id
        return attrs

    # -- commands -----------------------------------------------------------

    async def async_start(self) -> None:
        """Start cleaning, or resume if currently paused."""
        client = self._client
        if client is None:
            return
        if self._mqtt_state.get(STATE_CLEANING) == CLEANING_PAUSED:
            client.resume()
        else:
            client.start()

    async def async_pause(self) -> None:
        """Pause cleaning."""
        if self._client is not None:
            self._client.pause()

    async def async_stop(self, **kwargs: Any) -> None:
        """Stop cleaning."""
        if self._client is not None:
            self._client.stop()

    async def async_return_to_base(self, **kwargs: Any) -> None:
        """Return to the dock."""
        if self._client is not None:
            self._client.return_to_dock()
