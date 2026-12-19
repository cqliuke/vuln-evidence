# FIMI X8 Tele / Mini 3 / X8 Pro 2025 - Hard-coded Wi-Fi passphrase in the camera firmware

- **CVE ID**: pending
- **Vendor**: FIMI - https://www.fimi.com/ (download center: https://www.fimi.com/cn/download.html)
- **Affected**: FIMI X8 Tele camera firmware V1109D and Mini 3 camera firmware V1011B (`x8d_all_fw.bin`, SHA-256 `5ac46201a9e644e8b048006c1d426c5e4705c41f82e588f270910e5663fb6c03`); X8 Pro 2025 camera firmware V2005A (SHA-256 `2cc78ed485926a2f8e748ae20da6a128cc398a68fda75bfa82a25e2b489c095c`) - identical `/app/bin/wifi_service` (SHA-256 `c77fcbc72a5dea8d7520d24f43c5e043d55f967bd04063b153314c3c3cd65fb2`)
- **Class**: CWE-798 Use of Hard-coded Credentials
- **CVSS v3.1**: 8.8 AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Vendor contact**: support@fimi.com, 2026-12-19 (see the [index page](README.md#vendor-notification))

## Summary

`/app/bin/wifi_service` is a shell script that generates the hostapd configuration of the camera's Wi-Fi network. Its default configuration (`create_default_wifi_config_file()`) sets

```
NARROWBAND_WPA_PASSPHRASE=12345678
BROADBAND_WPA_PASSPHRASE=12345678
WIFI_BINDMAC=ff
```

In broadband mode (20/40/80 MHz) the generated hostapd configuration is

```
ssid=X8Tele_<last 6 hex digits of the camera MAC>
ignore_broadcast_ssid=0
wpa_key_mgmt=WPA-PSK
wpa_passphrase=12345678
```

with no `sta_macaddr` access-control list. The SSID is broadcast and contains six MAC digits, so the network is easy to identify, and the passphrase is the same on every device. The broadband passphrase is never rotated: the pairing routine only rewrites `NARROWBAND_WPA_PASSPHRASE` (see [finding 4](04-pairing-passphrase-weak-random.md)).

Anyone within radio range can therefore join the camera's Wi-Fi network and reach its services: the FTP server with a blank root password ([finding 2](02-ftp-blank-root-password.md)) and the unauthenticated control port that feeds the flight-controller UART ([finding 1](01-fmlink-udp-missing-authentication.md)).

## Evidence (lab run)

The vendor script was executed with the vendor BusyBox inside the firmware root file system (radio commands fail in the container, which is expected).

```
##### factory default: enable_wifi -> generated hostapd configuration (narrowband mode)
   ---- /tmp/wifi_config ----
   WIFI_BANDWIDTH=5m
   WIFI_MODE=ap
   [narrowband]
   WIFI_BINDMAC=ff
   NARROWBAND_WPA_PASSPHRASE=12345678
   [broadband]
   BROADBAND_HW_MODE=g
   BROADBAND_WPA_PASSPHRASE=12345678
   ---- /tmp/host_ap.conf (key lines) ----
   ssid=Drone_5e73e4
   sta_macaddr=ff
   wpa_key_mgmt=WPA-PSK
   wpa_passphrase=12345678

##### broadband mode (WIFI_BANDWIDTH=20m)
   ssid=X8Tele_5e73e4
   ignore_broadcast_ssid=0
   wpa_key_mgmt=WPA-PSK
   wpa_passphrase=12345678
   >> broadband configuration has NO sta_macaddr whitelist - only the passphrase 12345678
```

(`5e73e4` is the suffix of the test address `00:5e:32:5e:73:e4` used in the container.)

## Remediation

Generate a per-device passphrase from a cryptographically secure source on first boot, remove the hard-coded value from the script and add a station MAC ACL in broadband mode.
