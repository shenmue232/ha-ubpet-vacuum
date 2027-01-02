"""Constants for the UBPet Vacuum integration."""

DOMAIN = "ubpet_vacuum"

CONF_AREA = "area"
CONF_DOMAIN_URL = "domain_url"
CONF_CLIENT_ID = "client_id"
CONF_ACCESS_TOKEN = "access_token"
CONF_REFRESH_TOKEN = "refresh_token"
# Sign-in refusal bookkeeping (0.5.1), kept in the entry data so it
# survives the fresh coordinator built for every setup attempt:
# the wall-clock time of the last failed sign-in, and the client id
# whose sign-in was last refused (for one-time identity rotation).
CONF_LAST_LOGIN_FAILURE = "last_login_failure"
CONF_DENIED_CLIENT_ID = "denied_client_id"
# Optional genuine phone identity overrides (0.5.6), set via the
# options flow and stored in entry.options — never hardcoded.
# http_client_id replaces the generated X-UBT-ClientId;
# push_device_id replaces the derived push bind id. Removing an
# option reverts to the generated/derived value.
CONF_HTTP_CLIENT_ID = "http_client_id"
CONF_PUSH_DEVICE_ID = "push_device_id"
# Optional app TLS shape (0.5.7), default OFF: MQTT TLS with no
# hostname verification and no SNI, mimicking the app's Conscrypt
# setup (APK dig 1 Jan 2027 item 4). Certificate chain is still
# verified against system CAs. Diagnostic/elimination test only.
CONF_APP_TLS_SHAPE = "app_tls_shape"
CONF_MQTT_PERSISTENT_SESSION = "mqtt_persistent_session"
CONF_MQTT_SUBSCRIBE_ONLY = "mqtt_subscribe_only"

DEFAULT_AREA = "GB"

# App profile of the U Vacuum app (com.ubtrobot.robotvacuum.overseas),
# reverse engineered from the app's own configuration.
APP_ID = "24010005"
APP_VERSION = "1.11.4"
APP_KEY = "33855f0aa1ef4cf78bacd069f0f0172e"
PASSWORD_SALT = "9cb06cd103064100b86d67d412e844f0"
BOOTSTRAP_BASE = "https://ucsp-oversea.ubtrobot.com"

# Product key of the UBPet V10, hardcoded in the app when it builds
# the vacuum's MQTT node; also present on the device record itself.
PRODUCT_KEY = "52ef234159c1"
