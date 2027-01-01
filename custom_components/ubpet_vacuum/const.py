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
