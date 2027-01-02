"""Client for UBTECH's UCSP cloud, the backend of the U Vacuum app.

Protocol notes (reverse engineered from U Vacuum 1.11.4):

* Every request is signed: header ``X-UBT-Sign`` is
  ``"<md5> <timestamp_ms> <nonce> v2"`` where the md5 is taken over
  ``timestamp_ms + appKey + nonce + clientId`` and the nonce is the
  first 10 characters of a random UUID.
* The account password is never sent in plain text: the app sends
  ``md5(password + PASSWORD_SALT)``.
* Email sign-in uses ``accountType`` 2 and an ``area`` country code;
  the area decides which regional host the account lives on
  (GB -> https://ucsp-eu.ubtrobot.com).
* After sign-in, calls carry the access token in the ``Authorization``
  header, with no "Bearer" prefix.
"""

from __future__ import annotations

import hashlib
import logging
import time
import uuid
from typing import Any

import aiohttp

from .const import (
    APP_ID,
    APP_KEY,
    APP_VERSION,
    BOOTSTRAP_BASE,
    PASSWORD_SALT,
    PRODUCT_KEY,
)

_LOGGER = logging.getLogger(__name__)

USERCENTER = "/usercenter/v1"
PLATFORM = "/platform/v1"
DEVICE_TRANSPORT = "/device-transport"

_SUCCESS_CODES = (0, 10000)


def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def new_client_id() -> str:
    """Generate a client id in the app's format (0.5.2).

    The app's X-UBT-ClientId is MD5hex(ANDROID_ID): 32 lowercase hex
    chars, stable per install. Earlier builds used a dashed UUID,
    which no real app install ever sends — format alone marked the
    integration as a non-app client (APK investigation, 31 Dec 2026).
    """
    return _md5(uuid.uuid4().hex)


def is_app_format_client_id(client_id: str) -> bool:
    """True if the id matches the app's MD5-hex format."""
    return (
        len(client_id) == 32
        and all(c in "0123456789abcdef" for c in client_id)
    )


class UcspError(Exception):
    """Error returned by the UCSP API."""

    def __init__(self, message: str, code: Any = None) -> None:
        super().__init__(message)
        self.code = code


class UcspAuthError(UcspError):
    """Sign-in failed or the token was rejected."""


class UcspClient:
    """Minimal UCSP client for one account."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        client_id: str,
        push_device_id_override: str | None = None,
    ) -> None:
        """Initialise with a stable client id (the app uses a device id).

        push_device_id_override (0.5.6): a genuine phone push id
        from the options flow, used verbatim in the push bind
        instead of the derived format-matched id.
        """
        self._session = session
        self.client_id = client_id
        self._push_device_id_override = push_device_id_override or None
        self.access_token: str | None = None
        self.refresh_token: str | None = None
        self.user: dict[str, Any] | None = None

    def _signed_headers(self, authorized: bool = False) -> dict[str, str]:
        ts = str(int(time.time() * 1000))
        nonce = str(uuid.uuid4())[:10]
        sign = _md5(f"{ts}{APP_KEY}{nonce}{self.client_id}")
        headers = {
            "X-UBT-AppId": APP_ID,
            "X-UBT-ClientId": self.client_id,
            "X-UBT-Sign": f"{sign} {ts} {nonce} v2",
            # Captured app traffic (1 Jan 2027) sends plain "en",
            # not "en-GB" as earlier builds guessed (0.5.4).
            "X-UBT-Language": "en",
            "Content-Type": "application/json; charset=UTF-8",
            # Match the app's OkHttp defaults (0.5.2); aiohttp's own
            # User-Agent marked every request as non-app.
            "User-Agent": "okhttp/4.10.0",
            "Accept-Encoding": "gzip",
        }
        if authorized and self.access_token:
            headers["Authorization"] = self.access_token
        return headers

    async def _request(
        self,
        method: str,
        url: str,
        *,
        authorized: bool = False,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        try:
            async with self._session.request(
                method,
                url,
                headers=self._signed_headers(authorized),
                json=json_body,
                timeout=aiohttp.ClientTimeout(total=30),
            ) as resp:
                payload = await resp.json(content_type=None)
                http_status = resp.status
        except aiohttp.ClientError as err:
            raise UcspError(f"Connection error: {err}") from err

        if not isinstance(payload, dict):
            raise UcspError(f"Unexpected response from {url}: {payload!r}")

        code = payload.get("code")
        message = payload.get("message")
        status_obj = payload.get("status")
        if isinstance(status_obj, dict):
            if code is None:
                code = status_obj.get("code")
            if not message:
                message = status_obj.get("message")
        data = payload.get("data")

        if http_status == 401 or (code is not None and code not in _SUCCESS_CODES):
            raise UcspAuthError(message or f"Request failed ({code})", code)
        if data is None:
            if authorized and message and any(
                phrase in message.lower()
                for phrase in (
                    "access denied",
                    "unauthorized",
                    "unauthorised",
                    "invalid token",
                    "token expired",
                    "login required",
                )
            ):
                # UCSP answers a killed/superseded session on
                # authorised endpoints with a SUCCESS-coded
                # envelope, no data and a denial message instead
                # of a 401 (from 29 Dec 02:21 the device list
                # failed this way for hours and the coordinator's
                # refresh/sign-in recovery never ran, because the
                # denial was classified as a generic error). It is
                # an auth failure — classify it as one so the
                # recovery path runs. (Fixed in 0.5.0.)
                raise UcspAuthError(message, code)
            raise UcspError(message or f"No data in response from {url}", code)
        return data

    async def get_area_domain(self, area: str) -> str:
        """Return the regional host for an area code, e.g. GB."""
        data = await self._request("GET", f"{BOOTSTRAP_BASE}{USERCENTER}/area-domains")
        for group in data.get("groupList", []):
            for item in group.get("areaDomainList", []):
                if item.get("area") == area and item.get("domainUrl"):
                    return item["domainUrl"]
        default = data.get("defaultAreaDomain") or {}
        if default.get("domainUrl"):
            return default["domainUrl"]
        raise UcspError(f"Area {area} not found in area-domains response")

    async def login(
        self, domain: str, email: str, password: str, area: str
    ) -> dict[str, Any]:
        """Sign in with email + password and store the tokens."""
        # Exactly the captured app body (1 Jan 2027): no areaCode
        # field at all — earlier builds sent "areaCode": null,
        # which no real app install sends (0.5.4).
        body = {
            "account": email,
            "accountType": 2,
            "area": area,
            "password": _md5(password + PASSWORD_SALT),
        }
        data = await self._request(
            "POST", f"{domain}{USERCENTER}/users/login/password", json_body=body
        )
        self._store_tokens(data)
        if isinstance(data, dict):
            self.user = data.get("userDTO")
        return data

    @property
    def push_device_id(self) -> str:
        """Stable push device id in the app's format (0.5.4).

        The real app binds an Alibaba ACCS push device id (32
        lowercase hex chars) that we cannot reproduce — it is
        issued by Alibaba's push SDK to that phone install. We
        send a format-matched id derived deterministically from
        our stable client id, so it is the same on every sign-in
        for a given install, exactly as the app's is. A genuine
        phone push id from the options flow (0.5.6) overrides the
        derived value verbatim.
        """
        if self._push_device_id_override:
            return self._push_device_id_override
        return _md5(f"{self.client_id}:push")

    async def report_presence(
        self, domain: str, device: dict[str, Any] | None = None
    ) -> None:
        """Post-sign-in housekeeping, in the app's captured order (0.5.4).

        Patched-APK capture, 1 Jan 2027: after login/password and
        device-transport/mqtt/v1/login the app sends, in order:
        POST push-center/v1/mobile-push/bind
        {"clientType": "ANDROID", "pushDeviceId": "<32 hex>"},
        PUT usercenter/v1/user/app-version {"appVersion": "1.11.4"},
        (then session-task/devices reads), PUT
        push-center/v1/client-screen/1, and POST
        base-management/v1/application-device/version with the
        device firmware/product key. Earlier builds skipped the
        push bind entirely and sent a user-client/language call
        the capture shows the app does not make; MQTT routing may
        be registered by this sequence (sign-in fixed in 0.5.2,
        MQTT still silent through 0.5.3). Called from
        _rebind_mqtt after the fresh sign-in + mqtt_login, so the
        relative order matches the capture. Fire-and-forget: each
        result is logged, nothing here fails login or the update.
        """
        device = device or {}
        calls: tuple[tuple[str, str, dict[str, Any] | None], ...] = (
            ("POST", f"{domain}/push-center/v1/mobile-push/bind",
             {"clientType": "ANDROID",
              "pushDeviceId": self.push_device_id}),
            ("PUT", f"{domain}{USERCENTER}/user/app-version",
             {"appVersion": APP_VERSION}),
            ("PUT", f"{domain}/push-center/v1/client-screen/1", None),
            ("POST",
             f"{domain}/base-management/v1/application-device/version",
             {"appVersion": APP_VERSION,
              "deviceVersionDTOList": [{
                  "deviceVersion": str(
                      device.get("firmwareVersion") or "1.10.5"
                  ),
                  "productKey": str(
                      device.get("productKey") or PRODUCT_KEY
                  ),
              }]}),
        )
        for method, url, body in calls:
            try:
                result = await self._raw_request(
                    method, url, authorized=True,
                    send_json=body is not None, json_body=body,
                )
                _LOGGER.info(
                    "UBPet presence %s -> http=%s code=%s %s",
                    url.rsplit("/", 2)[-2] + "/" + url.rsplit("/", 1)[-1],
                    result.get("http_status"), result.get("code"),
                    result.get("message") or result.get("error") or "",
                )
            except Exception:  # noqa: BLE001 - housekeeping never fails login
                _LOGGER.debug("UBPet presence call failed", exc_info=True)

    async def refresh(self, domain: str) -> dict[str, Any]:
        """Exchange the refresh token for a new token pair."""
        if not self.refresh_token:
            raise UcspAuthError("No refresh token stored")
        data = await self._request(
            "POST",
            f"{domain}{USERCENTER}/users/refresh-token",
            json_body={"refreshToken": self.refresh_token},
        )
        # The refresh response may be a bare token group or a full
        # user+token payload; handle both.
        self._store_tokens(data if isinstance(data, dict) else {})
        return data

    def _store_tokens(self, data: dict[str, Any]) -> None:
        group = data.get("tokenDTO") or data
        if not isinstance(group, dict):
            return
        access = group.get("accessToken") or {}
        refresh = group.get("refreshToken") or {}
        if isinstance(access, dict) and access.get("token"):
            self.access_token = access["token"]
        elif isinstance(group.get("token"), str):
            self.access_token = group["token"]
        if isinstance(refresh, dict) and refresh.get("token"):
            self.refresh_token = refresh["token"]

    async def get_devices(self, domain: str) -> Any:
        """Return the account's device list, exactly as the API sends it."""
        return await self._request(
            "GET",
            f"{domain}{PLATFORM}/device-relation/user/devices",
            authorized=True,
        )

    async def _raw_request(
        self,
        method: str,
        url: str,
        *,
        authorized: bool = False,
        send_json: bool = False,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send a request and report the envelope without raising.

        Used by mqtt_login(), whose endpoint answers some request
        shapes with a bare server error; the caller decides what a
        failure means. Returns a dict with http_status, code, message
        and data (data only on success).
        """
        headers = self._signed_headers(authorized)
        kwargs: dict[str, Any] = {
            "headers": headers,
            "timeout": aiohttp.ClientTimeout(total=30),
        }
        if send_json:
            kwargs["json"] = json_body
        else:
            headers.pop("Content-Type", None)
        try:
            async with self._session.request(method, url, **kwargs) as resp:
                http_status = resp.status
                payload = await resp.json(content_type=None)
        except aiohttp.ClientError as err:
            return {"http_status": None, "error": f"Connection error: {err}"}
        except Exception as err:  # noqa: BLE001 - probe must record, not raise
            return {"http_status": None, "error": f"Bad response: {err}"}

        if not isinstance(payload, dict):
            return {"http_status": http_status, "error": f"Non-JSON: {payload!r}"}
        code = payload.get("code")
        message = payload.get("message")
        status_obj = payload.get("status")
        if isinstance(status_obj, dict):
            if code is None:
                code = status_obj.get("code")
            if not message:
                message = status_obj.get("message")
        result: dict[str, Any] = {
            "http_status": http_status,
            "code": code,
            "message": message,
        }
        if code in _SUCCESS_CODES and payload.get("data") is not None:
            result["data"] = payload["data"]
        return result

    async def mqtt_login(self, domain: str) -> dict[str, Any]:
        """Fetch this account's MQTT broker credentials.

        The U Vacuum app's MqttServiceApi method takes no parameters,
        and live testing (v0.3.0's probe) pinned the accepted shape
        down: a signed, authorised GET with no body against the area
        domain. POSTs — with or without a body — are answered with
        code 10007 (server internal error). A success payload is
        {mqttUrl, username, password}.
        """
        result = await self._raw_request(
            "GET",
            f"{domain}{DEVICE_TRANSPORT}/mqtt/v1/login",
            authorized=True,
        )
        data = result.get("data")
        if isinstance(data, dict) and data.get("mqttUrl"):
            _LOGGER.info("UBPet MQTT login response keys: %s", sorted(data.keys()))
            unexpected = sorted(set(data) - {"mqttUrl", "username", "password"})
            if unexpected:
                _LOGGER.warning("UBPet MQTT login unexpected keys: %s", unexpected)
            _LOGGER.info(
                "UBPet MQTT login ok: mqttUrl=%s username=%s",
                data.get("mqttUrl"),
                data.get("username"),
            )
            return data
        message = (
            result.get("error")
            or result.get("message")
            or "MQTT login failed"
        )
        raise UcspError(str(message), result.get("code"))

    # -- device maps (v0.6, read-only) --------------------------------

    async def get_device_maps(
        self, domain: str, device_id: str
    ) -> list[dict[str, Any]]:
        """List saved maps, newest first (probe 2 Jan 2027)."""
        data = await self._request(
            "GET",
            f"{domain}/vacuum/v1/device-map/list"
            f"?deviceId={device_id}&pageNum=1&pageSize=20",
            authorized=True,
        )
        records = data.get("records") if isinstance(data, dict) else data
        return [r for r in (records or []) if isinstance(r, dict)]

    async def get_file_download_url(
        self, domain: str, resource_id: Any
    ) -> str | None:
        """Fresh download URL for a file resource.

        The signed OSS URLs inside the map DTO answer 403; this
        endpoint returns a working regional URL. The URL is used
        server-side only and never logged or exposed.
        """
        data = await self._request(
            "GET",
            f"{domain}{PLATFORM}/file-resource/download/get-batch"
            f"?resourceIds={resource_id}",
            authorized=True,
        )
        items = data if isinstance(data, list) else [data]
        for item in items:
            if isinstance(item, dict):
                url = item.get("downloadUrl") or item.get("url")
                if url:
                    return str(url)
        return None

    async def download_bytes(self, url: str) -> bytes:
        """Download a resource without logging its signed URL."""
        try:
            async with self._session.get(
                url, timeout=aiohttp.ClientTimeout(total=30)
            ) as resp:
                if resp.status != 200:
                    raise UcspError(
                        f"Map resource download failed ({resp.status})"
                    )
                return await resp.read()
        except aiohttp.ClientError as err:
            raise UcspError("Map resource download failed") from err
