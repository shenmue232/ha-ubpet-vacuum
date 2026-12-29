"""Diagnostics support for UBPet Vacuum."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import HomeAssistant

from .const import (
    CONF_ACCESS_TOKEN,
    CONF_CLIENT_ID,
    CONF_DENIED_CLIENT_ID,
    CONF_REFRESH_TOKEN,
    DOMAIN,
)

TO_REDACT = {
    CONF_PASSWORD,
    CONF_EMAIL,
    CONF_ACCESS_TOKEN,
    CONF_REFRESH_TOKEN,
    "password",
}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: ConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    coordinator = hass.data[DOMAIN][entry.entry_id]
    client = coordinator.mqtt_client
    return {
        "entry_data": async_redact_data(dict(entry.data), TO_REDACT),
        "devices": async_redact_data(coordinator.data, TO_REDACT),
        "mqtt_info": async_redact_data(coordinator.mqtt_info, TO_REDACT),
        "mqtt_error": coordinator.mqtt_error,
        "coordinator": {
            "last_error": coordinator.last_error,
            "last_success": coordinator.last_success,
            # Sign-in refusal state (0.5.1): which client identity
            # is in use, whether one was already refused, and
            # whether the persistent sign-in backoff is active.
            "client_id": entry.data.get(CONF_CLIENT_ID),
            "denied_client_id": entry.data.get(CONF_DENIED_CLIENT_ID),
            "login_backoff_active": coordinator._login_backoff_active(),
        },
        "mqtt_connected": client.connected if client is not None else False,
        "mqtt_state": async_redact_data(
            client.diagnostics_state() if client is not None else {},
            TO_REDACT,
        ),
    }
