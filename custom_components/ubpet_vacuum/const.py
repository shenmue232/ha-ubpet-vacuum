"""Constants for the UBPet Vacuum integration."""

DOMAIN = "ubpet_vacuum"

CONF_AREA = "area"
CONF_DOMAIN_URL = "domain_url"
CONF_CLIENT_ID = "client_id"
CONF_ACCESS_TOKEN = "access_token"
CONF_REFRESH_TOKEN = "refresh_token"

DEFAULT_AREA = "GB"

# App profile of the U Vacuum app (com.ubtrobot.robotvacuum.overseas),
# reverse engineered from the app's own configuration.
APP_ID = "24010005"
APP_KEY = "33855f0aa1ef4cf78bacd069f0f0172e"
PASSWORD_SALT = "9cb06cd103064100b86d67d412e844f0"
BOOTSTRAP_BASE = "https://ucsp-oversea.ubtrobot.com"

# Product key of the UBPet V10, hardcoded in the app when it builds
# the vacuum's MQTT node; also present on the device record itself.
PRODUCT_KEY = "52ef234159c1"
