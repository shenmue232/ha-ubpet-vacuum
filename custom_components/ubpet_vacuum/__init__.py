"""The UBPet Vacuum integration."""

from __future__ import annotations

import logging
import time
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .api import (
    UcspAuthError,
    UcspClient,
    UcspError,
    is_app_format_client_id,
    new_client_id,
)
from .const import (
    CONF_ACCESS_TOKEN,
    CONF_APP_TLS_SHAPE,
    CONF_AREA,
    CONF_CLIENT_ID,
    CONF_DENIED_CLIENT_ID,
    CONF_DOMAIN_URL,
    CONF_HTTP_CLIENT_ID,
    CONF_LAST_LOGIN_FAILURE,
    CONF_MQTT_PERSISTENT_SESSION,
    CONF_MQTT_SUBSCRIBE_ONLY,
    CONF_PUSH_DEVICE_ID,
    CONF_REFRESH_TOKEN,
    DOMAIN,
    PRODUCT_KEY,
)
from .map_render import parse_areas, render_map_png
from .mqtt_client import UbpetMqttClient

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SENSOR, Platform.VACUUM, Platform.CAMERA]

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
        # v0.6 static map: rendered PNG + metadata, refreshed on
        # poll only when the latest map version changes.
        self.map_data: dict[str, Any] | None = None
        self._map_key: Any = None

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
        """Full password sign-in: exactly one attempt (0.5.2).

        The 0.5.1 rotate-and-retry is removed. The APK investigation
        (31 Dec 2026) showed the app's client id is MD5-hex, stable
        per install, and never rotates; our dashed UUIDs and
        rotation marked us as a non-app client. Setup migrates a
        legacy id to app format once; after that the identity is
        stable and a refusal is left to the persistent backoff.
        """
        entry = self.config_entry
        email = entry.data[CONF_EMAIL]
        password = entry.data[CONF_PASSWORD]
        area = entry.data[CONF_AREA]
        await self.client.login(domain, email, password, area)
        # Presence housekeeping runs in _rebind_mqtt, after the
        # mqtt_login, matching the app's captured order (0.5.4).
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
            await self._fetch_map(domain, devices)
            if not self._bound_once:
                # First update after (re)setup: bind MQTT to a
                # genuinely fresh sign-in (see _rebind_mqtt). Later
                # polls take the quiet path — no auth churn.
                self._bound_once = True
                await self._rebind_mqtt(domain, devices)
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
        await self._fetch_map(domain, devices)
        await self._rebind_mqtt(domain, devices)
        return devices

    async def _fetch_map(self, domain: str, devices: Any) -> None:
        """Fetch + render latest saved map (v0.6, read-only).

        Never fails the update. Signed URLs stay server-side.
        Probe 2 Jan: map endpoints answer with the stored
        client_id; the genuine-phone http_client_id option got
        401, so fall back to a stored-id client sharing tokens.
        """
        try:
            device_list = _device_list(devices)
            if not device_list:
                return
            device_id = str(_first(device_list[0], _ID_KEYS) or "")
            if not device_id:
                return
            clients = [self.client]
            stored_id = str(self.config_entry.data.get(CONF_CLIENT_ID) or "")
            if stored_id and stored_id != self.client.client_id:
                alt = UcspClient(self.client._session, stored_id)
                alt.access_token = self.client.access_token
                alt.refresh_token = self.client.refresh_token
                clients.append(alt)
            last_err: Exception | None = None
            for client in clients:
                try:
                    maps = await client.get_device_maps(domain, device_id)
                    if not maps:
                        return
                    latest = maps[0]
                    key = (latest.get("mapId"), latest.get("version"),
                           latest.get("updateTime"))
                    if key == self._map_key and self.map_data:
                        return
                    ground_id = next(
                        (v for k, v in latest.items()
                         if "ground" in k.lower()
                         and "resource" in k.lower()
                         and "url" not in k.lower() and v),
                        None,
                    )
                    if ground_id is None:
                        _LOGGER.warning(
                            "UBPet map: no ground resource id in %s",
                            sorted(latest.keys()),
                        )
                        return
                    url = await client.get_file_download_url(
                        domain, ground_id
                    )
                    if not url:
                        return
                    ground = await client.download_bytes(url)
                    map_view = latest.get("mapView") or {}
                    png = await self.hass.async_add_executor_job(
                        render_map_png, ground, map_view
                    )
                    if not png:
                        return
                    self._map_key = key
                    self.map_data = {
                        "png": png,
                        "map_name": latest.get("deviceMapName"),
                        "map_id": latest.get("mapId"),
                        "map_unique_id": latest.get("mapUniqueId"),
                        "version": latest.get("version"),
                        "updated": latest.get("updateTime"),
                        "width": map_view.get("w"),
                        "height": map_view.get("h"),
                        "rooms": [
                            {"aid": a["aid"], "name": a["name"]}
                            for a in parse_areas(map_view)
                        ],
                        "dock": map_view.get("dock"),
                        "map_count": len(maps),
                    }
                    _LOGGER.info(
                        "UBPet map rendered: %s rooms=%s",
                        latest.get("deviceMapName"),
                        len(self.map_data["rooms"]),
                    )
                    return
                except Exception as err:  # noqa: BLE001
                    last_err = err
            if last_err is not None:
                _LOGGER.warning("UBPet map fetch failed: %s", last_err)
        except Exception:  # noqa: BLE001 - map never fails poll
            _LOGGER.debug("UBPet map fetch error", exc_info=True)

    async def _rebind_mqtt(
        self, domain: str, devices: Any = None
    ) -> None:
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
        # App's captured post-sign-in sequence (0.5.4): push bind,
        # app-version, client-screen/1, application-device/version
        # — after mqtt_login, before the MQTT client (re)connects.
        # Fire-and-forget inside report_presence.
        device_list = _device_list(devices) or _device_list(self.data)
        await self.client.report_presence(
            domain, device_list[0] if device_list else None
        )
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
        # App TLS shape (0.5.7), default off.
        app_tls_shape=bool(entry.options.get(CONF_APP_TLS_SHAPE)),
        persistent_session=bool(entry.options.get(CONF_MQTT_PERSISTENT_SESSION)),
        subscribe_only=bool(entry.options.get(CONF_MQTT_SUBSCRIBE_ONLY)),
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
    client_id = entry.data[CONF_CLIENT_ID]
    if not is_app_format_client_id(client_id):
        # One-time migration (0.5.2): replace the legacy dashed-UUID
        # identity with the app's MD5-hex format, then keep it stable.
        client_id = new_client_id()
        data = dict(entry.data)
        data[CONF_CLIENT_ID] = client_id
        data.pop(CONF_DENIED_CLIENT_ID, None)
        data.pop(CONF_LAST_LOGIN_FAILURE, None)
        hass.config_entries.async_update_entry(entry, data=data)
        _LOGGER.warning(
            "UBPet client identity migrated to app format (0.5.2)"
        )
    # Genuine phone identity overrides (0.5.6): when set in the
    # options flow, the phone's real X-UBT-ClientId and push id
    # are used verbatim. The stored generated client_id above is
    # left untouched, so clearing the options reverts cleanly.
    http_client_id = str(entry.options.get(CONF_HTTP_CLIENT_ID) or "")
    push_device_id = str(entry.options.get(CONF_PUSH_DEVICE_ID) or "")
    if http_client_id and is_app_format_client_id(http_client_id):
        client_id = http_client_id
        _LOGGER.info("UBPet using genuine phone HTTP client id (option)")
    if push_device_id and not is_app_format_client_id(push_device_id):
        push_device_id = ""
    if push_device_id:
        _LOGGER.info("UBPet using genuine phone push id (option)")
    client = UcspClient(
        async_get_clientsession(hass),
        client_id,
        push_device_id_override=push_device_id or None,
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
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))
    _ensure_mqtt_client(hass, entry, coordinator)
    entry.async_on_unload(
        coordinator.async_add_listener(
            lambda: _ensure_mqtt_client(hass, entry, coordinator)
        )
    )
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def _async_update_listener(
    hass: HomeAssistant, entry: ConfigEntry
) -> None:
    """Reload the entry when options change (0.5.6 identity)."""
    await hass.config_entries.async_reload(entry.entry_id)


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
