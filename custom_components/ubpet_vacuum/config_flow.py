"""Config flow for UBPet Vacuum."""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import (
    is_app_format_client_id,
    new_client_id,
    UcspAuthError,
    UcspClient,
    UcspError,
)
from .const import (
    CONF_ACCESS_TOKEN,
    CONF_APP_TLS_SHAPE,
    CONF_AREA,
    CONF_CLIENT_ID,
    CONF_DOMAIN_URL,
    CONF_HTTP_CLIENT_ID,
    CONF_MQTT_PERSISTENT_SESSION,
    CONF_MQTT_SUBSCRIBE_ONLY,
    CONF_PUSH_DEVICE_ID,
    CONF_REFRESH_TOKEN,
    DEFAULT_AREA,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)

STEP_USER_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_EMAIL): str,
        vol.Required(CONF_PASSWORD): str,
        vol.Required(CONF_AREA, default=DEFAULT_AREA): str,
    }
)


class UbpetVacuumConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for UBPet Vacuum."""

    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: ConfigEntry,
    ) -> UbpetVacuumOptionsFlow:
        """Return the options flow handler."""
        return UbpetVacuumOptionsFlow()

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the sign-in step."""
        errors: dict[str, str] = {}
        if user_input is not None:
            email = user_input[CONF_EMAIL].strip()
            password = user_input[CONF_PASSWORD]
            area = user_input[CONF_AREA].strip().upper() or DEFAULT_AREA
            await self.async_set_unique_id(email.lower())
            self._abort_if_unique_id_configured()

            client = UcspClient(
                async_get_clientsession(self.hass), new_client_id()
            )
            try:
                domain = await client.get_area_domain(area)
                await client.login(domain, email, password, area)
                devices = await client.get_devices(domain)
            except UcspAuthError:
                errors["base"] = "invalid_auth"
            except UcspError:
                errors["base"] = "cannot_connect"
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Unexpected error during UBPet sign-in")
                errors["base"] = "unknown"
            else:
                _LOGGER.info(
                    "UBPet sign-in ok for %s; device list type: %s",
                    email,
                    type(devices).__name__,
                )
                return self.async_create_entry(
                    title=email,
                    data={
                        CONF_EMAIL: email,
                        CONF_PASSWORD: password,
                        CONF_AREA: area,
                        CONF_DOMAIN_URL: domain,
                        CONF_CLIENT_ID: client.client_id,
                        CONF_ACCESS_TOKEN: client.access_token,
                        CONF_REFRESH_TOKEN: client.refresh_token,
                    },
                )

        return self.async_show_form(
            step_id="user", data_schema=STEP_USER_SCHEMA, errors=errors
        )


def _clean_identity_options(
    user_input: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate optional identity overrides (0.5.6).

    Returns (options, errors). Blank fields are dropped (removing
    an option reverts to the generated/derived identity); a
    provided value must be exactly 32 lowercase hex chars, the
    app's format for both ids.
    """
    options: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for key in (CONF_HTTP_CLIENT_ID, CONF_PUSH_DEVICE_ID):
        value = str(user_input.get(key) or "").strip()
        if not value:
            continue
        if not is_app_format_client_id(value):
            errors[key] = "invalid_identity"
        else:
            options[key] = value
    # App TLS shape (0.5.7): stored only when on, so the default
    # (off, secure TLS) is also the absent-option state.
    if user_input.get(CONF_APP_TLS_SHAPE):
        options[CONF_APP_TLS_SHAPE] = True
    if user_input.get(CONF_MQTT_PERSISTENT_SESSION):
        options[CONF_MQTT_PERSISTENT_SESSION] = True
    if user_input.get(CONF_MQTT_SUBSCRIBE_ONLY):
        options[CONF_MQTT_SUBSCRIBE_ONLY] = True
    return options, errors


class UbpetVacuumOptionsFlow(OptionsFlow):
    """Options: identity overrides (0.5.6) + app TLS shape (0.5.7)."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the identity options step."""
        errors: dict[str, str] = {}
        if user_input is not None:
            options, errors = _clean_identity_options(user_input)
            if not errors:
                return self.async_create_entry(title="", data=options)
        current = self.config_entry.options
        schema = vol.Schema(
            {
                vol.Optional(
                    CONF_HTTP_CLIENT_ID,
                    default=current.get(CONF_HTTP_CLIENT_ID, ""),
                ): str,
                vol.Optional(
                    CONF_PUSH_DEVICE_ID,
                    default=current.get(CONF_PUSH_DEVICE_ID, ""),
                ): str,
                vol.Optional(
                    CONF_APP_TLS_SHAPE,
                    default=bool(current.get(CONF_APP_TLS_SHAPE)),
                ): bool,
                vol.Optional(
                    CONF_MQTT_PERSISTENT_SESSION,
                    default=bool(current.get(CONF_MQTT_PERSISTENT_SESSION)),
                ): bool,
                vol.Optional(
                    CONF_MQTT_SUBSCRIBE_ONLY,
                    default=bool(current.get(CONF_MQTT_SUBSCRIBE_ONLY)),
                ): bool,
            }
        )
        return self.async_show_form(
            step_id="init", data_schema=schema, errors=errors
        )
