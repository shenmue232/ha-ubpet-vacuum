"""The UBPet Vacuum integration."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import UcspAuthError, UcspClient, UcspError
from .const import (
    CONF_ACCESS_TOKEN,
    CONF_AREA,
    CONF_CLIENT_ID,
    CONF_DOMAIN_URL,
    CONF_REFRESH_TOKEN,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SENSOR]

SCAN_INTERVAL = timedelta(minutes=5)


class UbpetCoordinator(DataUpdateCoordinator[Any]):
    """Coordinator that polls the UCSP device list."""

    def __init__(
        self, hass: HomeAssistant, entry: ConfigEntry, client: UcspClient
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=SCAN_INTERVAL,
        )
        self.config_entry = entry
        self.client = client
        self.mqtt_info: Any = None
        self.mqtt_error: str | None = None

    async def _async_update_data(self) -> Any:
        domain = self.config_entry.data[CONF_DOMAIN_URL]
        try:
            devices = await self.client.get_devices(domain)
            await self._probe_mqtt(domain)
            return devices
        except UcspAuthError:
            pass
        except UcspError as err:
            raise UpdateFailed(str(err)) from err

        # Token rejected: try the refresh token, then a fresh sign-in.
        try:
            await self.client.refresh(domain)
            devices = await self.client.get_devices(domain)
        except UcspError:
            try:
                await self.client.login(
                    domain,
                    self.config_entry.data[CONF_EMAIL],
                    self.config_entry.data[CONF_PASSWORD],
                    self.config_entry.data[CONF_AREA],
                )
                devices = await self.client.get_devices(domain)
            except UcspAuthError as err:
                raise ConfigEntryAuthFailed(str(err)) from err
            except UcspError as err:
                raise UpdateFailed(str(err)) from err

        self._save_tokens()
        return devices

    async def _probe_mqtt(self, domain: str) -> None:
        """Fetch MQTT broker credentials once, for protocol discovery.

        Never fails the update: the outcome (broker URL and username,
        or the error) is kept for diagnostics. The broker password is
        held in memory only and redacted from diagnostics and logs.
        """
        if self.mqtt_info is not None:
            return
        try:
            info = await self.client.mqtt_login(domain)
        except UcspError as err:
            self.mqtt_error = f"{err} (code={err.code})"
            _LOGGER.warning("UBPet MQTT login probe failed: %s", self.mqtt_error)
            return
        self.mqtt_info = info
        self.mqtt_error = None
        if isinstance(info, dict):
            _LOGGER.info(
                "UBPet MQTT login ok: mqttUrl=%s username=%s",
                info.get("mqttUrl"),
                info.get("username"),
            )
        else:
            _LOGGER.info("UBPet MQTT login ok, payload type: %s", type(info))

    def _save_tokens(self) -> None:
        data = dict(self.config_entry.data)
        if (
            data.get(CONF_ACCESS_TOKEN) != self.client.access_token
            or data.get(CONF_REFRESH_TOKEN) != self.client.refresh_token
        ):
            data[CONF_ACCESS_TOKEN] = self.client.access_token
            data[CONF_REFRESH_TOKEN] = self.client.refresh_token
            self.hass.config_entries.async_update_entry(
                self.config_entry, data=data
            )


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up UBPet Vacuum from a config entry."""
    client = UcspClient(
        async_get_clientsession(hass), entry.data[CONF_CLIENT_ID]
    )
    client.access_token = entry.data.get(CONF_ACCESS_TOKEN)
    client.refresh_token = entry.data.get(CONF_REFRESH_TOKEN)

    coordinator = UbpetCoordinator(hass, entry, client)
    try:
        await coordinator.async_config_entry_first_refresh()
    except ConfigEntryAuthFailed:
        raise
    except Exception as err:  # noqa: BLE001
        raise ConfigEntryNotReady(str(err)) from err
    coordinator._save_tokens()

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        hass.data[DOMAIN].pop(entry.entry_id, None)
    return unload_ok
