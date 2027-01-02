"""MQTT client for one UBPet V10 vacuum.

Connects to UBTECH's broker (credentials from ``UcspClient.mqtt_login``)
and speaks the protobuf "rosa things" protocol described in
``proto.py``: commands are INVOKE_REQUEST messages to the thing/service
topic, state arrives as REPORT_DATA messages on the property/event
topics, and a wildcard READ_REQUEST per cluster (mirroring the app)
seeds the state right after connect.

Addressing notes (protocol report §1, Unknown #1): topics are built
from the robot's serialNumber, which was not traced end-to-end to a
UCSP device-record field; the record's ``deviceId`` is the leading
candidate and is what the caller passes in here. The report topics the
app subscribes to are keyed by that same id, so if the live vacuum
reports on a different id we will see nothing and can revisit.

paho-mqtt runs its own network thread; all public methods here are
safe to call from the Home Assistant event loop.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import ssl
import threading
import time
import uuid
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

import paho.mqtt.client as mqtt

from . import proto
from .const import APP_ID

_LOGGER = logging.getLogger(__name__)

# Cluster ids on endpoint 10 (plus onlineStatus on endpoint 0).
CLUSTER_GLOBAL_STATE = 1000
CLUSTER_DIAGNOSIS = 1001
CLUSTER_CLEANING = 1002
CLUSTER_NAVIGATION = 1003
CLUSTER_SYSTEM_STATUS = 1004
CLUSTER_MAP = 1005

ENDPOINT_VACUUM = 10
ENDPOINT_NODE = 0

# Cleaning commands (cluster 1002).
CMD_START_V2 = 100  # StartOptionsV2; firmware >= 1.1.25 (the V10 is on 1.10.5)
CMD_PAUSE = 1
CMD_RESUME = 2
CMD_STOP = 3

# Navigation commands (cluster 1003).
CMD_RETURN_TO_DOCK = 0

# VacuumingModeV2.DEFAULT_SCOPE: whole-home clean.
MODE_DEFAULT_SCOPE = 2

# CleaningState values (for the return-to-dock pre-stop check).
CLEANING_WORKING = 1
CLEANING_PAUSED = 2

WILDCARD_ATTRIBUTE = 0xFFFFFFFF

# Clusters synced with a wildcard read on connect, mirroring the app.
# Cluster 1005 (map) is included beyond the report's core list because
# the app syncs map attribute 2 and return-to-dock needs a map id.
# 0.5.5 adds 1006/1014/1101/1104 (app-synced clusters, APK dig
# 1 Jan 2027 item 3) as a diagnostic: a reply on any of them proves
# the read path even if the core clusters stay silent.
READ_CLUSTERS = (
    (ENDPOINT_VACUUM, CLUSTER_GLOBAL_STATE),
    (ENDPOINT_VACUUM, CLUSTER_DIAGNOSIS),
    (ENDPOINT_VACUUM, CLUSTER_CLEANING),
    (ENDPOINT_VACUUM, CLUSTER_NAVIGATION),
    (ENDPOINT_VACUUM, CLUSTER_SYSTEM_STATUS),
    (ENDPOINT_VACUUM, CLUSTER_MAP),
    (ENDPOINT_VACUUM, 1006),
    (ENDPOINT_VACUUM, 1014),
    (ENDPOINT_VACUUM, 1101),
    (ENDPOINT_VACUUM, 1104),
    (ENDPOINT_NODE, 0),
)

STATUS_NAMES = {
    0: "SUCCESS",
    1: "FAILURE",
    2: "UNSUPPORTED_ACCESS",
    3: "UNSUPPORTED_ENDPOINT",
    4: "INVALID_ACTION",
    5: "UNSUPPORTED_COMMAND",
    6: "INVALID_COMMAND",
    7: "UNSUPPORTED_ATTRIBUTE",
    8: "CONSTRAINT_ERROR",
    9: "UNSUPPORTED_WRITE",
    10: "RESOURCE_EXHAUSTED",
    11: "NOT_FOUND",
    12: "UNREPORTABLE_ATTRIBUTE",
    13: "INVALID_DATA_TYPE",
    14: "UNSUPPORTED_READ",
    15: "TIMEOUT",
    16: "UNSUPPORTED_NODE",
    17: "BUSY",
    18: "UNSUPPORTED_CLUSTER",
    19: "UNSUPPORTED_EVENT",
    20: "PATHS_EXHAUSTED",
}

_AUTH_FAILURE_RCS = (4, 5)  # bad username/password, not authorised
_AUTH_REFRESH_MIN_INTERVAL = 60.0


def _parse_broker_url(mqtt_url: str) -> tuple[str, int, bool]:
    """Split an mqtt(s):// URL into (host, port, use_tls)."""
    parsed = urlparse(mqtt_url)
    use_tls = parsed.scheme == "mqtts"
    host = parsed.hostname or ""
    port = parsed.port or (8883 if use_tls else 1883)
    return host, port, use_tls


class _NoSniSSLContext(ssl.SSLContext):
    """SSLContext that never sends SNI (0.5.7, app TLS shape).

    paho passes ``server_hostname=self._host`` to wrap_socket, and
    its tls_insecure_set only disables hostname checking — SNI is
    still sent (APK dig 1 Jan 2027 item 4). The app's Conscrypt
    setup sends no explicit SNI and does no hostname verification.
    Dropping server_hostname here removes the SNI extension from
    the ClientHello. Certificate chain verification is unaffected.
    """

    def wrap_socket(  # type: ignore[override]
        self,
        sock: Any,
        server_side: bool = False,
        do_handshake_on_connect: bool = True,
        suppress_ragged_eofs: bool = True,
        server_hostname: str | None = None,
        session: Any = None,
    ) -> ssl.SSLSocket:
        return super().wrap_socket(
            sock,
            server_side=server_side,
            do_handshake_on_connect=do_handshake_on_connect,
            suppress_ragged_eofs=suppress_ragged_eofs,
            server_hostname=None,
            session=session,
        )


def _make_app_tls_context() -> ssl.SSLContext:
    """Build the app-shaped TLS context (0.5.7, option-gated).

    Mirrors what the APK controls: default trust manager (system
    CAs, CERT_REQUIRED), no hostname verification, no SNI, no ALPN
    (none is set). Cipher order is left at OpenSSL defaults — the
    dig recovered no cipher list from the app, and Python/OpenSSL
    cannot reproduce Conscrypt's ClientHello (JA3/JA4) exactly.
    """
    context = _NoSniSSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # PROTOCOL_TLS_CLIENT enables hostname checking; the app does
    # none. Order matters: check_hostname must be off before
    # verify_mode can stay CERT_REQUIRED without a hostname.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_default_certs()
    return context


class UbpetMqttClient:
    """Owns the broker connection and the decoded state of one vacuum."""

    def __init__(
        self,
        *,
        loop: asyncio.AbstractEventLoop,
        mqtt_info: dict[str, Any],
        product_key: str,
        device_id: str,
        user_id: str,
        client_id: str,
        credential_refresher: Callable[[], Awaitable[dict[str, Any]]] | None = None,
        on_update: Callable[[], None] | None = None,
        app_tls_shape: bool = False,
        persistent_session: bool = False,
        subscribe_only: bool = False,
    ) -> None:
        """Initialise (does not connect; call connect()).

        ``device_id`` doubles as the robot serialNumber in topics and
        as destination_node_id (see module docstring). ``user_id`` is
        the source_node_id, as a string. ``credential_refresher`` is an
        async callable returning fresh mqtt_info, used after a broker
        auth refusal. ``on_update`` is called (from the paho thread)
        whenever the decoded state changes.
        """
        self._loop = loop
        self._product_key = product_key
        self._device_id = device_id
        self._user_id = str(user_id)
        self._client_id = client_id
        self._credential_refresher = credential_refresher
        self._on_update = on_update
        # 0.5.7: app-shaped TLS (no hostname check, no SNI),
        # option-gated, default off — see _make_app_tls_context.
        self._app_tls_shape = app_tls_shape
        self._persistent_session = persistent_session
        self._subscribe_only = subscribe_only
        self.connack_rc = None
        self.inbound_count = 0
        self.inbound_topics = []
        self.publish_count = 0
        self.inbound_details = []
        self.session_present = None

        self._mqtt_info = mqtt_info
        self._host, self._port, self._tls = _parse_broker_url(
            str(mqtt_info.get("mqttUrl", ""))
        )

        self.state: dict[tuple[int, int, int], Any] = {}
        self.connected = False
        self.last_error: str | None = None
        # Per-topic subscription outcome (granted QoS, 128 = refused,
        # None = no SUBACK seen yet), for diagnostics (0.4.9).
        self.subscriptions: dict[str, int | None] = {}
        self._pending_subs: list[str] = []
        # 0.5.5: one batched SUBSCRIBE packet (app shape, APK dig
        # 1 Jan 2027 item 2); initial reads wait for its SUBACK.
        self._pending_sub_mid: int | None = None
        # 0.5.8: app sends QoS0 pair as one packet then four single
        # QoS1 packets (instrumented log 1 Jan 2027: 5 SUBACKs for
        # 6 topics); reads wait for all of them.
        self._pending_sub_mids: set[int] = set()
        self._initial_reads_pending = False
        # Device online flag from the onoffline topic (0.5.8);
        # None until a parseable payload arrives.
        self.device_online: bool | None = None
        self._has_state = False
        self._map_id: str | None = None

        self._lock = threading.Lock()
        self._client: mqtt.Client | None = None
        self._reread_thread: threading.Thread | None = None
        self._stopped = False
        self._refreshing_credentials = False
        self._last_auth_refresh = 0.0

    # -- topics ---------------------------------------------------------

    @property
    def _service_topic(self) -> str:
        return (
            f"/{self._product_key}/{self._device_id}/{self._user_id}"
            "/thing/service"
        )

    @property
    def _get_topic(self) -> str:
        return (
            f"/{self._product_key}/{self._device_id}/{self._user_id}"
            "/shadow/property/get"
        )

    def _subscribe_topics(self) -> list[tuple[str, int]]:
        """App subscribe set/order (instrumented log, 1 Jan 2027).

        QoS 0 customer-service + onoffline register before CONNECT
        and flush first; then four QoS 1 topics. No upload/reply:
        the app never subscribes it, and nothing in our code waits
        on replies there (invoke/status responses arrive on the
        report topics), so dropping it loses nothing.
        """
        base = f"/{self._product_key}/{self._device_id}"
        return [
            (f"customer-service/public-notice/user/{APP_ID}/{self._user_id}", 0),
            (f"{base}/onoffline", 0),
            (f"{base}/thing/property/post", 1),
            (f"{base}/+/+/+/thing/property/post", 1),
            (f"{base}/+/+/+/thing/event/post", 1),
            (f"{base}/{self._user_id}/shadow/property/get_reply", 1),
            # NOTE: broad "/{productKey}/#" refused (SUBACK 128, 0.4.3).
        ]

    # -- lifecycle ------------------------------------------------------

    def _apply_tls(self, client: mqtt.Client) -> None:
        """Configure broker TLS, honouring the app-shape option."""
        if self._app_tls_shape:
            _LOGGER.info(
                "UBPet MQTT using app TLS shape (no hostname "
                "verification, no SNI; chain still verified)"
            )
            client.tls_set_context(_make_app_tls_context())
        else:
            client.tls_set(cert_reqs=ssl.CERT_REQUIRED)

    def connect(self) -> None:
        """Create the paho client and connect (non-blocking).

        (Named connect, not start: start() below is the vacuum's
        start-cleaning command.)
        """
        client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION1,
            client_id=self._client_id,
            clean_session=not self._persistent_session,
        )
        client.on_connect = self._on_connect
        client.on_disconnect = self._on_disconnect
        client.on_message = self._on_message
        client.on_subscribe = self._on_subscribe
        if self._tls:
            self._apply_tls(client)
        client.username_pw_set(
            str(self._mqtt_info.get("username", "")),
            str(self._mqtt_info.get("password", "")),
        )
        client.reconnect_delay_set(min_delay=1, max_delay=60)
        self._client = client
        self._stopped = False
        _LOGGER.info(
            "UBPet MQTT connecting to %s:%s as %s",
            self._host,
            self._port,
            self._mqtt_info.get("username"),
        )
        client.connect_async(self._host, self._port, keepalive=60)
        client.loop_start()
        if self._reread_thread is None or not self._reread_thread.is_alive():
            self._reread_thread = threading.Thread(
                target=self._reread_loop,
                name="ubpet-mqtt-reread",
                daemon=True,
            )
            self._reread_thread.start()

    def _reread_loop(self) -> None:
        """Re-send the initial attribute reads every 60 seconds.

        The app re-issues its fetches on every UI sync; our one-shot
        reads at connect time can land while the robot is asleep and
        are then gone. Repeating them while connected means the
        robot gets a fresh read within a minute of waking, whenever
        that happens.
        """
        while not self._stopped:
            for _ in range(60):
                if self._stopped:
                    return
                time.sleep(1)
            if self._stopped:
                return
            if self._client is not None and self.connected:
                try:
                    self._send_initial_reads()
                except Exception:  # noqa: BLE001 - keep the loop alive
                    _LOGGER.debug(
                        "UBPet MQTT periodic re-read failed", exc_info=True
                    )

    def close(self) -> None:
        """Disconnect and stop the network thread."""
        self._stopped = True
        if self._client is not None:
            try:
                self._client.disconnect()
                self._client.loop_stop()
            except Exception:  # noqa: BLE001 - shutdown best effort
                _LOGGER.debug("UBPet MQTT close raised", exc_info=True)
            self._client = None
        self.connected = False

    @property
    def has_state(self) -> bool:
        """True once at least one attribute report has been decoded."""
        return self._has_state

    @property
    def map_id(self) -> str | None:
        """The current map id, once learned from a map/state report."""
        return self._map_id

    def state_snapshot(self) -> dict[tuple[int, int, int], Any]:
        """Return a shallow copy of the decoded state dict."""
        with self._lock:
            return dict(self.state)

    def diagnostics_state(self) -> dict[str, Any]:
        """Return a JSON-friendly summary of the state for diagnostics."""
        summary: dict[str, Any] = {}
        for (endpoint, cluster, attribute), value in self.state_snapshot().items():
            key = f"{endpoint}/{cluster}/{attribute}"
            if isinstance(value, bytes):
                summary[key] = f"<{len(value)} bytes>"
            else:
                summary[key] = value
        summary["device_online"] = self.device_online
        summary["clean_session"] = not self._persistent_session
        summary["session_present"] = self.session_present
        summary["subscribe_only"] = self._subscribe_only
        summary["connack_rc"] = self.connack_rc
        summary["inbound_count"] = self.inbound_count
        summary["inbound_topics"] = list(self.inbound_topics)
        summary["publish_count"] = self.publish_count
        summary["inbound_details"] = list(self.inbound_details[-30:])
        for topic, granted in self.subscriptions.items():
            summary[f"sub:{topic}"] = granted
        return summary

    # -- paho callbacks (network thread) ---------------------------------

    def _on_connect(
        self, client: mqtt.Client, userdata: Any, flags: Any, rc: int
    ) -> None:
        self.connack_rc = rc
        if rc != 0:
            self.connected = False
            self.last_error = f"Broker refused connection (rc={rc})"
            _LOGGER.warning("UBPet MQTT connect refused: rc=%s", rc)
            if rc in _AUTH_FAILURE_RCS:
                self._refresh_credentials()
            self._notify()
            return
        self.connected = True
        self.last_error = None
        if isinstance(flags, dict):
            self.session_present = bool(flags.get("session present"))
        _LOGGER.info("UBPet MQTT connected (clean_session=%s, session_present=%s)", not self._persistent_session, self.session_present)
        # QoS 1, matching the app: every subscription it makes
        # requests AT_LEAST_ONCE (Lfe/i;->h() -> Subscription
        # qosValue=1; transport dig 28 Dec 2026).
        # 0.5.5 (APK dig 1 Jan 2027 item 2): the app re-sends all
        # registered subscriptions in ONE SUBSCRIBE packet on
        # CONNACK, and its UI-driven reads normally land after
        # SUBACK. Match that packet shape: batch all five topics
        # into a single subscribe call and hold the initial reads
        # until the SUBACK for that packet arrives (_on_subscribe).
        topics = self._subscribe_topics()
        self._pending_subs = [topic for topic, _ in topics]
        for topic, _ in topics:
            self.subscriptions[topic] = None
        # 0.5.8 packet shape: QoS0 pair in one SUBSCRIBE, then each
        # QoS1 topic in its own packet, app order. Reads gated on
        # every SUBACK (60s re-read loop is the fallback).
        packets = [topics[:2]] + [[t] for t in topics[2:]]
        self._pending_sub_mids = set()
        failed = False
        for packet in packets:
            result, mid = client.subscribe(packet)
            if result == mqtt.MQTT_ERR_SUCCESS:
                self._pending_sub_mids.add(mid)
            else:
                failed = True
                _LOGGER.warning(
                    "UBPet MQTT subscribe packet failed locally (rc=%s)", result
                )
        self._pending_sub_mid = None
        if self._pending_sub_mids and not failed:
            self._initial_reads_pending = True
            _LOGGER.debug(
                "UBPet MQTT subscribes sent (%d packets, %d topics)",
                len(packets), len(topics),
            )
        else:
            self._initial_reads_pending = False
            self._send_initial_reads()
        self._notify()

    def _on_subscribe(
        self, client: mqtt.Client, userdata: Any, mid: int, granted_qos: Any
    ) -> None:
        # DIAGNOSTIC (0.4.3): a granted QoS of 128 means the broker
        # refused that subscription (e.g. an ACL rule), which paho
        # otherwise swallows silently. Since 0.4.9 the outcome is
        # also recorded per topic for the diagnostics download.
        for qos in granted_qos:
            topic = self._pending_subs.pop(0) if self._pending_subs else None
            if topic is not None:
                self.subscriptions[topic] = qos
            if qos == 128:
                _LOGGER.warning(
                    "UBPet MQTT subscription REFUSED by broker (mid=%s)", mid
                )
            else:
                _LOGGER.info(
                    "UBPet MQTT subscription granted (mid=%s, qos=%s)",
                    mid,
                    qos,
                )
        # 0.5.5: release the initial reads once the batched
        # SUBSCRIBE is acknowledged (even if a topic was refused —
        # the reply topics may still be granted, and the 60 s
        # re-read loop keeps retrying regardless).
        self._pending_sub_mids.discard(mid)
        if self._initial_reads_pending and not self._pending_sub_mids:
            self._pending_sub_mid = None
            self._initial_reads_pending = False
            _LOGGER.info(
                "UBPet MQTT subscriptions acknowledged; "
                "sending initial reads"
            )
            self._send_initial_reads()

    def _on_disconnect(
        self, client: mqtt.Client, userdata: Any, rc: int
    ) -> None:
        self.connected = False
        # A SUBACK for the old connection will never arrive;
        # reconnect re-subscribes and re-arms the gated reads.
        self._pending_sub_mid = None
        self._pending_sub_mids = set()
        self._pending_subs = []
        self._initial_reads_pending = False
        if rc != 0 and not self._stopped:
            _LOGGER.warning(
                "UBPet MQTT disconnected unexpectedly (rc=%s); "
                "paho will reconnect",
                rc,
            )
        self._notify()

    def _on_message(
        self, client: mqtt.Client, userdata: Any, msg: mqtt.MQTTMessage
    ) -> None:
        # DIAGNOSTIC (0.4.3): log every arriving topic at INFO so the
        # robot's real publish topics are visible in the HA log even
        # if decoding then fails.
        self.inbound_count += 1
        self.inbound_topics.append(msg.topic)
        _LOGGER.info(
            "UBPet MQTT message received on topic %s (%d bytes)",
            msg.topic,
            len(msg.payload),
        )
        try:
            self._handle_message(msg.topic, msg.payload)
        except Exception:  # noqa: BLE001 - never kill the network loop
            _LOGGER.exception("UBPet MQTT message handling failed")

    # -- message handling -------------------------------------------------

    def _handle_message(self, topic: str, payload: bytes) -> None:
        if topic.endswith("/onoffline") or topic.startswith(
            "customer-service/"
        ):
            self._handle_notice(topic, payload)
            return
        message = proto.decode_interaction(payload)
        opcode = message["opcode"]
        detail = {"topic_suffix": topic.rsplit("/",2)[-1], "bytes": len(payload), "opcode": opcode}
        try:
            if opcode == proto.OP_STATUS_RESPONSE:
                detail["status"] = proto.decode_status_response(message["payload"])
            elif opcode == proto.OP_REPORT_DATA:
                a,e = proto.decode_report_data(message["payload"]); detail["attrs"]=[str(x["path"]) for x in a]; detail["events"]=len(e)
                detail["fields"]=[(f,w,len(v) if isinstance(v,(bytes,bytearray)) else v) for f,w,v in proto.iter_fields(message["payload"])][:10]
                for f,w,v in proto.iter_fields(message["payload"]):
                    if w==2:
                        detail[f"sub{f}"]=[(ff,ww,len(vv) if isinstance(vv,(bytes,bytearray)) else vv) for ff,ww,vv in proto.iter_fields(v)][:10]
                        break
        except Exception as err:
            detail["decode_error"]=type(err).__name__
        self.inbound_details.append(detail)
        body = message["payload"]
        _LOGGER.debug(
            "UBPet MQTT message on %s: opcode=%s exchange=%s",
            topic,
            opcode,
            message["exchange_id"],
        )
        if opcode == proto.OP_REPORT_DATA:
            attributes, events = proto.decode_report_data(body)
            for report in attributes:
                self._store_attribute(report)
            for event in events:
                _LOGGER.debug(
                    "UBPet MQTT event report: path=%s (%d bytes)",
                    event["path"],
                    len(event["data"]),
                )
            if attributes:
                self._notify()
        elif opcode == proto.OP_INVOKE_RESPONSE:
            for response in proto.decode_invoke_response(body):
                status = response.get("status")
                name = STATUS_NAMES.get(status, str(status))
                if status in (0, None):
                    _LOGGER.debug(
                        "UBPet MQTT invoke %s -> %s", response.get("path"), name
                    )
                else:
                    _LOGGER.warning(
                        "UBPet MQTT invoke %s -> %s", response.get("path"), name
                    )
        elif opcode == proto.OP_STATUS_RESPONSE:
            status = proto.decode_status_response(body)
            name = STATUS_NAMES.get(status, str(status))
            if status == 0:
                _LOGGER.debug("UBPet MQTT status response: SUCCESS")
            else:
                _LOGGER.warning("UBPet MQTT status response: %s", name)
        else:
            _LOGGER.debug("UBPet MQTT unhandled opcode %s", opcode)

    def _handle_notice(self, topic: str, payload: bytes) -> None:
        """onoffline / customer-service notice (0.5.8).

        Payload format unknown (instrumented app received periodic
        QoS2 publishes, topic not logged); log shape, and parse
        online/offline if it is plain text or JSON.
        """
        text = payload.decode("utf-8", "replace").strip()
        _LOGGER.info(
            "UBPet MQTT notice on %s (%d bytes): %r",
            topic, len(payload), text[:120],
        )
        online: bool | None = None
        lowered = text.lower()
        if lowered in ("online", "1", "true"):
            online = True
        elif lowered in ("offline", "0", "false"):
            online = False
        else:
            try:
                data = json.loads(text)
            except ValueError:
                data = None
            if isinstance(data, dict):
                for key in ("online", "isOnline", "status", "state"):
                    value = data.get(key)
                    if isinstance(value, bool):
                        online = value
                        break
                    if isinstance(value, str) and value.lower() in (
                        "online", "offline",
                    ):
                        online = value.lower() == "online"
                        break
                    if isinstance(value, int) and value in (0, 1):
                        online = bool(value)
                        break
        if topic.endswith("/onoffline") and online is not None:
            if online != self.device_online:
                self.device_online = online
                _LOGGER.info("UBPet device online=%s", online)
                self._notify()

    def _store_attribute(self, report: dict[str, Any]) -> None:
        endpoint, cluster, attribute = report["path"]
        value = proto.decode_attribute(endpoint, cluster, attribute, report["data"])
        with self._lock:
            self.state[(endpoint, cluster, attribute)] = value
            self._has_state = True
            self._learn_map_id(endpoint, cluster, attribute, value)

    def _learn_map_id(
        self, endpoint: int, cluster: int, attribute: int, value: Any
    ) -> None:
        """Cache the current map id for return-to-dock (report §3/§4)."""
        if not isinstance(value, dict):
            return
        candidate: str | None = None
        if (endpoint, cluster, attribute) == (10, CLUSTER_MAP, 0):
            uuids = value.get("map_uuids") or []
            candidate = uuids[0] if uuids else None
        elif (endpoint, cluster, attribute) == (10, CLUSTER_MAP, 2):
            candidate = value.get("map_uuid")
        elif (endpoint, cluster, attribute) == (10, CLUSTER_CLEANING, 1):
            candidate = value.get("mid")
        if candidate:
            if candidate != self._map_id:
                _LOGGER.debug("UBPet MQTT learned map id %s", candidate)
            self._map_id = candidate

    def _notify(self) -> None:
        if self._on_update is not None:
            try:
                self._on_update()
            except Exception:  # noqa: BLE001 - callback must not kill paho
                _LOGGER.debug("UBPet MQTT update callback raised", exc_info=True)

    # -- sending ------------------------------------------------------------

    def _envelope(self, opcode: int, payload: bytes) -> bytes:
        return proto.encode_interaction(
            opcode=opcode,
            payload=payload,
            source_node_id=self._user_id,
            destination_node_id=self._device_id,
            message_id=f"1-{uuid.uuid4()}",
            # The app draws every exchange_id fresh from
            # kotlin.random.Random — uniform over the full 32-bit
            # range, no sequence. Our original 1, 2, 3... counter
            # replayed the same tiny ids on every start, in the one
            # field whose job is telling exchanges apart; if the
            # robot/gateway dedupes on it, every request looked
            # like a replay. (Fixed in 0.4.8.)
            exchange_id=random.getrandbits(32),
            message_flags=126,
        )

    def _publish(self, topic: str, payload: bytes) -> None:
        if self._client is None:
            _LOGGER.warning("UBPet MQTT publish attempted while stopped")
            return
        if self._subscribe_only:
            _LOGGER.warning("UBPet MQTT subscribe-only: suppressing publish")
            return
        self.publish_count += 1
        self._client.publish(topic, payload, qos=0, retain=False)

    def _send_invoke(
        self, cluster: int, command: int, command_fields: bytes = b""
    ) -> None:
        payload = proto.encode_invoke_request(
            (ENDPOINT_VACUUM, cluster, command), command_fields
        )
        self._publish(
            self._service_topic, self._envelope(proto.OP_INVOKE_REQUEST, payload)
        )

    def _send_initial_reads(self) -> None:
        """Wildcard-read each synced cluster, mirroring the app."""
        if self._subscribe_only:
            _LOGGER.info("UBPet MQTT subscribe-only: suppressing initial reads")
            return
        for endpoint, cluster in READ_CLUSTERS:
            payload = proto.encode_read_request(
                [(endpoint, cluster, WILDCARD_ATTRIBUTE)]
            )
            self._publish(
                self._get_topic, self._envelope(proto.OP_READ_REQUEST, payload)
            )

    # -- commands (called from the event loop) ------------------------------

    def start(self) -> None:
        """Start a whole-home clean (StartOptionsV2, DEFAULT_SCOPE)."""
        self._send_invoke(
            CLUSTER_CLEANING,
            CMD_START_V2,
            proto.encode_start_options_v2(MODE_DEFAULT_SCOPE),
        )

    def pause(self) -> None:
        """Pause cleaning."""
        self._send_invoke(CLUSTER_CLEANING, CMD_PAUSE)

    def resume(self) -> None:
        """Resume cleaning."""
        self._send_invoke(CLUSTER_CLEANING, CMD_RESUME)

    def stop(self) -> None:
        """Stop cleaning."""
        self._send_invoke(CLUSTER_CLEANING, CMD_STOP)

    def return_to_dock(self) -> None:
        """Return to dock, mirroring the app's two-step flow.

        If the vacuum is cleaning or paused, stop cleaning first,
        then invoke navigation "charge" with the current map id. If
        no map id has been learned yet, an empty StringValue is sent
        anyway (and logged) — the live test will show whether the
        vacuum accepts it.
        """
        with self._lock:
            cleaning_state = self.state.get(
                (ENDPOINT_VACUUM, CLUSTER_CLEANING, 0)
            )
        if cleaning_state in (CLEANING_WORKING, CLEANING_PAUSED):
            self.stop()
        map_id = self._map_id or ""
        if not map_id:
            _LOGGER.warning(
                "UBPet MQTT return-to-dock: no map id learned yet, "
                "sending an empty one"
            )
        self._send_invoke(
            CLUSTER_NAVIGATION,
            CMD_RETURN_TO_DOCK,
            proto.encode_string_value(map_id),
        )

    # -- credential refresh ---------------------------------------------------

    def _refresh_credentials(self) -> None:
        """Re-fetch broker credentials after an auth refusal."""
        if self._credential_refresher is None or self._stopped:
            return
        now = time.monotonic()
        if (
            self._refreshing_credentials
            or now - self._last_auth_refresh < _AUTH_REFRESH_MIN_INTERVAL
        ):
            return
        self._refreshing_credentials = True
        self._last_auth_refresh = now
        _LOGGER.info("UBPet MQTT refreshing broker credentials")
        future = asyncio.run_coroutine_threadsafe(
            self._credential_refresher(), self._loop
        )
        future.add_done_callback(self._credentials_refreshed)

    def _credentials_refreshed(self, future: "asyncio.Future[dict[str, Any]]") -> None:
        self._refreshing_credentials = False
        if self._stopped or self._client is None:
            return
        try:
            info = future.result()
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("UBPet MQTT credential refresh failed: %s", err)
            return
        if not isinstance(info, dict) or not info.get("mqttUrl"):
            _LOGGER.warning("UBPet MQTT credential refresh returned no broker")
            return
        self._mqtt_info = info
        host, port, tls = _parse_broker_url(str(info["mqttUrl"]))
        self._client.username_pw_set(
            str(info.get("username", "")), str(info.get("password", ""))
        )
        try:
            if (host, port, tls) != (self._host, self._port, self._tls):
                self._host, self._port, self._tls = host, port, tls
                if tls:
                    self._apply_tls(self._client)
                self._client.disconnect()
                self._client.connect_async(host, port, keepalive=60)
            else:
                self._client.reconnect()
        except Exception:  # noqa: BLE001
            _LOGGER.warning(
                "UBPet MQTT reconnect after credential refresh failed",
                exc_info=True,
            )
