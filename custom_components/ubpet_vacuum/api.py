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

from .const import APP_ID, APP_KEY, BOOTSTRAP_BASE, PASSWORD_SALT

_LOGGER = logging.getLogger(__name__)

USERCENTER = "/usercenter/v1"
PLATFORM = "/platform/v1"
DEVICE_TRANSPORT = "/device-transport"

_SUCCESS_CODES = (0, 10000)


def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


class UcspError(Exception):
    """Error returned by the UCSP API."""

    def __init__(self, message: str, code: Any = None) -> None:
        super().__init__(message)
        self.code = code


class UcspAuthError(UcspError):
    """Sign-in failed or the token was rejected."""


class UcspClient:
    """Minimal UCSP client for one account."""

    def __init__(self, session: aiohttp.ClientSession, client_id: str) -> None:
        """Initialise with a stable client id (the app uses a device id)."""
        self._session = session
        self.client_id = client_id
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
            "X-UBT-Language": "en",
            "Content-Type": "application/json",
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
        body = {
            "account": email,
            "accountType": 2,
            "areaCode": None,
            "password": _md5(password + PASSWORD_SALT),
            "area": area,
        }
        data = await self._request(
            "POST", f"{domain}{USERCENTER}/users/login/password", json_body=body
        )
        self._store_tokens(data)
        if isinstance(data, dict):
            self.user = data.get("userDTO")
        return data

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

    async def mqtt_login(self, domain: str) -> Any:
        """Ask the device-transport service for MQTT broker credentials.

        This is the same call the U Vacuum app makes before it can talk
        to a vacuum. The app receives {mqttUrl, username, password}.
        The request body the app sends is not yet known, so an empty
        JSON body is sent; the response (or the error) tells us what
        the service expects.
        """
        return await self._request(
            "POST",
            f"{domain}{DEVICE_TRANSPORT}/mqtt/v1/login",
            authorized=True,
            json_body={},
        )
