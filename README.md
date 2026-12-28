# UBPet Vacuum for Home Assistant

A custom Home Assistant integration for the **UBPet V10 robot vacuum**
(the one controlled by UBTECH's **U Vacuum** app).

The V10 has no official Home Assistant support. This integration talks
to the same UBTECH UCSP cloud the U Vacuum app uses, with the app's own
signing scheme, reverse engineered from the Android app
(`com.ubtrobot.robotvacuum.overseas`, v1.11.4).

## Status

**v0.1.0 — discovery release.** Sign-in works against the real cloud
and the account's device list is pulled into Home Assistant as sensors
(one per device, with the full raw device record as attributes). Vacuum
control entities come once the device record and command protocol are
mapped.

## Install (manual)

1. Copy `custom_components/ubpet_vacuum` into your Home Assistant
   `config/custom_components/` folder.
2. Restart Home Assistant.
3. Settings → Devices & services → Add integration → "UBPet Vacuum".
4. Sign in with the email and password you use in the U Vacuum app,
   and your country/area code (e.g. `GB`).

Your password is only used on your own Home Assistant to sign in to
the UCSP cloud, the same way the app does (it is salted and hashed
before it is sent, exactly as the app sends it).

## How it works

* App profile: appId `24010005`, host resolved per area from
  `ucsp-oversea.ubtrobot.com/usercenter/v1/area-domains`
  (GB → `ucsp-eu.ubtrobot.com`).
* Requests are signed with `X-UBT-Sign`:
  `md5(timestamp_ms + appKey + nonce + clientId)`, formatted as
  `"<md5> <timestamp_ms> <nonce> v2"`.
* Sign-in: `POST /usercenter/v1/users/login/password`
  (email = accountType 2, password sent as `md5(password + salt)`).
* Device list: `GET /platform/v1/device-relation/user/devices`
  with the access token in the `Authorization` header.
