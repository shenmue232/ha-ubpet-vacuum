"""Diagnostics support for UBPet Vacuum."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import HomeAssistant

from .const import (
    CONF_ACCESS_TOKEN,
    CONF_APP_TLS_SHAPE,
    CONF_CLIENT_ID,
    CONF_DENIED_CLIENT_ID,
    CONF_HTTP_CLIENT_ID,
    CONF_MQTT_PERSISTENT_SESSION,
    CONF_PUSH_DEVICE_ID,
    CONF_REFRESH_TOKEN,
    DOMAIN,
)

TO_REDACT = {
    CONF_PASSWORD,
    CONF_EMAIL,
    CONF_ACCESS_TOKEN,
    CONF_REFRESH_TOKEN,
    CONF_CLIENT_ID,
    CONF_DENIED_CLIENT_ID,
    CONF_HTTP_CLIENT_ID,
    CONF_PUSH_DEVICE_ID,
    "password",
    "pushDeviceId",
    "username",
    "mqttUrl",
}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: ConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    coordinator = hass.data[DOMAIN][entry.entry_id]
    client = coordinator.mqtt_client
    return {
        "entry_data": async_redact_data(dict(entry.data), TO_REDACT),
        "entry_options": async_redact_data(
            dict(entry.options), TO_REDACT
        ),
        "devices": async_redact_data(coordinator.data, TO_REDACT),
        "mqtt_info_keys": sorted(coordinator.mqtt_info.keys()) if isinstance(coordinator.mqtt_info, dict) else None,
        "mqtt_error": coordinator.mqtt_error,
        "coordinator": {
            "last_error": coordinator.last_error,
            "last_success": coordinator.last_success,
            # Sign-in refusal state (0.5.1) and identity overrides
            # (0.5.6): flags only — identity values are redacted.
            "client_id": "**REDACTED**",
            "denied_client_id": (
                "**REDACTED**"
                if entry.data.get(CONF_DENIED_CLIENT_ID)
                else None
            ),
            "http_client_id_override": bool(
                entry.options.get(CONF_HTTP_CLIENT_ID)
            ),
            "push_device_id_override": bool(
                entry.options.get(CONF_PUSH_DEVICE_ID)
            ),
            # App TLS shape (0.5.7): boolean only.
            "app_tls_shape": bool(
                entry.options.get(CONF_APP_TLS_SHAPE)
            ),
            "mqtt_persistent_session": bool(entry.options.get(CONF_MQTT_PERSISTENT_SESSION)),
            "login_backoff_active": coordinator._login_backoff_active(),
        },
        "mqtt_connected": client.connected if client is not None else False,
        "mqtt_state": async_redact_data(
            client.diagnostics_state() if client is not None else {},
            TO_REDACT,
        ),
    }
