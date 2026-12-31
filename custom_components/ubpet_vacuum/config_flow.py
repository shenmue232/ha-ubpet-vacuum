"""Config flow for UBPet Vacuum."""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import new_client_id, UcspAuthError, UcspClient, UcspError
from .const import (
    CONF_ACCESS_TOKEN,
    CONF_AREA,
    CONF_CLIENT_ID,
    CONF_DOMAIN_URL,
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
