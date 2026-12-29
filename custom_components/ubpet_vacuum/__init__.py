"""The UBPet Vacuum integration."""

from __future__ import annotations

import logging
import time
import uuid
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .api import UcspAuthError, UcspClient, UcspError
from .const import (
    CONF_ACCESS_TOKEN,
    CONF_AREA,
    CONF_CLIENT_ID,
    CONF_DENIED_CLIENT_ID,
    CONF_DOMAIN_URL,
    CONF_LAST_LOGIN_FAILURE,
    CONF_REFRESH_TOKEN,
    DOMAIN,
    PRODUCT_KEY,
)
from .mqtt_client import UbpetMqttClient

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SENSOR, Platform.VACUUM]

SCAN_INTERVAL = timedelta(minutes=5)

# After a failed sign-in, wait this long before trying another one
# (0.5.1). The stamp is kept in the config entry data, so unlike
# 0.4.9's in-memory stamp it survives the fresh coordinator that
# every setup attempt builds — the 29 Dec 07:43 log showed sign-ins
# being retried at 5/10/20-second intervals despite the backoff.
LOGIN_BACKOFF_SECONDS = 1800

_ID_KEYS = ("deviceId", "id", "deviceSn", "sn", "deviceNo")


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
        self.mqtt_client: UbpetMqttClient | None = None
        self._bound_once = False
        # Diagnostics (0.4.9): what the last poll did. Sign-in
        # patience lives in the entry data (0.5.1, see _login).
        self.last_error: str | None = None
        self.last_success: str | None = None

    def _login_backoff_active(self) -> bool:
        """True while a recent sign-in failure is still cooling off.

        The stamp is read from the entry data (0.5.1), so it holds
        across setup retries and restarts.
        """
        try:
            stamp = float(
                self.config_entry.data.get(CONF_LAST_LOGIN_FAILURE) or 0
            )
        except (TypeError, ValueError):
            stamp = 0.0
        return time.time() - stamp < LOGIN_BACKOFF_SECONDS

    def _stamp_login_failure(self) -> None:
        data = dict(self.config_entry.data)
        data[CONF_LAST_LOGIN_FAILURE] = time.time()
        self.hass.config_entries.async_update_entry(
            self.config_entry, data=data
        )

    def _clear_login_failure(self) -> None:
        data = dict(self.config_entry.data)
        changed = False
        for key in (CONF_LAST_LOGIN_FAILURE, CONF_DENIED_CLIENT_ID):
            if key in data:
                del data[key]
                changed = True
        if changed:
            self.hass.config_entries.async_update_entry(
                self.config_entry, data=data
            )

    async def _login(self, domain: str) -> None:
        """Full password sign-in, with one client-identity rotation.

        Since 29 Dec 07:43 the platform refuses even a fresh
        password sign-in from this integration's stored client id
        ("Access denied" on the sign-in call itself, answered
        instantly, while the phone app signs in fine on the same
        password) — the likely residue of the overnight session
        fight and reconnect storm. The app generates its client id
        per install; ours has been stable since setup. So on the
        first refusal of the current identity, rotate once to a
        fresh client id and retry; if the fresh identity is refused
        too, record it and do not rotate again until a sign-in has
        succeeded (retries are governed by the persistent backoff).
        """
        entry = self.config_entry
        email = entry.data[CONF_EMAIL]
        password = entry.data[CONF_PASSWORD]
        area = entry.data[CONF_AREA]
        try:
            await self.client.login(domain, email, password, area)
        except UcspError:
            if entry.data.get(CONF_DENIED_CLIENT_ID) == self.client.client_id:
                raise
            old_id = self.client.client_id
            new_id = str(uuid.uuid4())
            data = dict(entry.data)
            data[CONF_CLIENT_ID] = new_id
            data[CONF_DENIED_CLIENT_ID] = old_id
            self.hass.config_entries.async_update_entry(entry, data=data)
            self.client.client_id = new_id
            _LOGGER.warning(
                "UBPet sign-in denied for the stored client identity; "
                "rotated to a fresh client identity and retrying once"
            )
            try:
                await self.client.login(domain, email, password, area)
            except UcspError:
                data = dict(entry.data)
                data[CONF_DENIED_CLIENT_ID] = new_id
                self.hass.config_entries.async_update_entry(
                    entry, data=data
                )
                raise
        self._clear_login_failure()

    async def _async_update_data(self) -> Any:
        """Record the outcome of each poll for diagnostics (0.4.9)."""
        try:
            result = await self._update_data()
        except Exception as err:  # noqa: BLE001 - recorded, then raised
            self.last_error = f"{type(err).__name__}: {err}"
            raise
        self.last_error = None
        self.last_success = dt_util.utcnow().isoformat()
        return result

    async def _update_data(self) -> Any:
        domain = self.config_entry.data[CONF_DOMAIN_URL]
        try:
            devices = await self.client.get_devices(domain)
            await self._fetch_mqtt_info(domain)
            if not self._bound_once:
                # First update after (re)setup: bind MQTT to a
                # genuinely fresh sign-in (see _rebind_mqtt). Later
                # polls take the quiet path — no auth churn.
                self._bound_once = True
                await self._rebind_mqtt(domain)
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
            if self._login_backoff_active():
                # A sign-in failed within the last 30 minutes; do
                # not keep poking the login endpoint (0.4.9, made
                # persistent in 0.5.1).
                raise UpdateFailed(
                    "UBPet sign-in recently failed; backing off"
                ) from None
            try:
                await self._login(domain)
                devices = await self.client.get_devices(domain)
            except UcspError as err:
                # Deliberately NOT ConfigEntryAuthFailed (0.4.9):
                # on 29 Dec at 02:21 a failed sign-in escalated to
                # a permanent reauth state and stopped all polling
                # until a human intervened — a transient platform
                # refusal must stay a retryable UpdateFailed.
                self._stamp_login_failure()
                raise UpdateFailed(str(err)) from err

        self._clear_login_failure()
        self._save_tokens()
        await self._rebind_mqtt(domain)
        return devices

    async def _rebind_mqtt(self, domain: str) -> None:
        """Re-fetch MQTT credentials and restart the MQTT client.

        UBTECH's platform keeps a single active session per account
        and appears to route the robot's MQTT traffic only to the
        session that signed in most recently. Our broker password
        stays *acceptable* after the phone app signs in over us —
        the client connects and subscribes — but no traffic is
        routed to it in either direction (live-verified 28 Dec
        2026: zero reports during app-run cleans, and an HA start
        command ignored, while the app showed the robot online).
        The mirror image is the app being signed out whenever our
        token is renewed. So whenever this coordinator renews its
        session (refresh or fresh sign-in, above), re-bind MQTT to
        that renewed session: fetch fresh broker credentials and
        restart the client with them. A failure here never fails
        the update itself.

        Since 0.4.7 the re-bind starts with a FULL fresh sign-in
        (password login), not just a token refresh: live tests on
        0.4.6 showed a refresh / a fresh broker-credential fetch
        alone does not move the robot's traffic — the routing
        follows a full sign-in. The price is the platform's
        one-session rule: this signs the phone app out. Home
        Assistant is the primary controller, so that is accepted
        and deliberate.
        """
        try:
            await self._login(domain)
            self._save_tokens()
        except UcspError as err:
            # Fall through and try the broker-credential fetch with
            # whatever session we already hold.
            self._stamp_login_failure()
            _LOGGER.warning("UBPet fresh sign-in for re-bind failed: %s", err)
        try:
            info = await self.client.mqtt_login(domain)
        except UcspError as err:
            self.mqtt_error = f"{err} (code={err.code})"
            _LOGGER.warning(
                "UBPet MQTT re-bind login failed: %s", self.mqtt_error
            )
            return
        self.mqtt_info = info
        self.mqtt_error = None
        old_client = self.mqtt_client
        self.mqtt_client = None
        if old_client is not None:
            old_client.close()
        _ensure_mqtt_client(self.hass, self.config_entry, self)
        _LOGGER.info("UBPet MQTT client re-bound to the renewed session")

    async def _fetch_mqtt_info(self, domain: str) -> None:
        """Fetch the MQTT broker credentials once, after sign-in.

        Retried on later polls until it succeeds, then never again:
        the broker password is held in memory only and redacted from
        diagnostics. A failure here never fails the update itself.
        """
        if self.mqtt_info is not None:
            return
        try:
            self.mqtt_info = await self.client.mqtt_login(domain)
            self.mqtt_error = None
        except UcspError as err:
            self.mqtt_error = f"{err} (code={err.code})"
            _LOGGER.warning("UBPet MQTT login failed: %s", self.mqtt_error)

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


def _ensure_mqtt_client(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: UbpetCoordinator
) -> None:
    """Create and connect the MQTT client once credentials exist.

    Called after the first refresh and on every coordinator update,
    so a credentials fetch that only succeeds on a later poll still
    gets its client. The client is kept on the coordinator (which
    lives in hass.data as before) for the vacuum platform and
    diagnostics to reach.
    """
    if coordinator.mqtt_client is not None or not coordinator.mqtt_info:
        return
    devices = _device_list(coordinator.data)
    if not devices:
        return
    device = devices[0]
    device_id = _first(device, _ID_KEYS)
    if not device_id:
        _LOGGER.warning("UBPet device record has no device id: %s", device)
        return

    user_id = device.get("userId")
    if user_id in (None, ""):
        # The broker username is "<appId>&<userId>&<platform>"; its
        # middle segment is the userId the MQTT protocol addresses by.
        parts = str(coordinator.mqtt_info.get("username", "")).split("&")
        user_id = parts[1] if len(parts) > 1 else ""

    async def _refresh_credentials() -> dict[str, Any]:
        info = await coordinator.client.mqtt_login(
            entry.data[CONF_DOMAIN_URL]
        )
        coordinator.mqtt_info = info
        coordinator.mqtt_error = None
        return info

    def _notify() -> None:
        hass.loop.call_soon_threadsafe(coordinator.async_update_listeners)

    # The app connects to the broker with clientId "android-<userId>"
    # (recovered from the APK's DI module, tf.c1), so we match it.
    # NOTE: this is only the MQTT client id; the HTTP API keeps its
    # own X-UBT-ClientId. (An earlier build note claimed the clientId
    # was the verified cause of the broker accepting our connection
    # but routing nothing to it; that turned out to be wrong — the
    # same silence occurred with the app-style clientId. The routing
    # follows the account's most recent sign-in instead; see
    # _rebind_mqtt.)
    mqtt_client_id = (
        f"android-{user_id}" if user_id else coordinator.client.client_id
    )
    client = UbpetMqttClient(
        loop=hass.loop,
        mqtt_info=coordinator.mqtt_info,
        product_key=str(device.get("productKey") or PRODUCT_KEY),
        device_id=str(device_id),
        user_id=str(user_id),
        client_id=mqtt_client_id,
        credential_refresher=_refresh_credentials,
        on_update=_notify,
    )
    coordinator.mqtt_client = client
    client.connect()
    _LOGGER.info(
        "UBPet MQTT client started for device %s (user %s)",
        device_id,
        user_id,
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
    _ensure_mqtt_client(hass, entry, coordinator)
    entry.async_on_unload(
        coordinator.async_add_listener(
            lambda: _ensure_mqtt_client(hass, entry, coordinator)
        )
    )
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    coordinator: UbpetCoordinator | None = hass.data.get(DOMAIN, {}).get(
        entry.entry_id
    )
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        if coordinator is not None and coordinator.mqtt_client is not None:
            coordinator.mqtt_client.close()
            coordinator.mqtt_client = None
        hass.data[DOMAIN].pop(entry.entry_id, None)
    return unload_ok
