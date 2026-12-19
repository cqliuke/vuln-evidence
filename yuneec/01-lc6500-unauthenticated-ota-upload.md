# Yuneec LC6500 wireless module - unauthenticated firmware-upload endpoint

- **CVE ID**: pending
- **Vendor**: Yuneec International - https://www.yuneec.com/ (download center: https://yuneec.com/downloads/)
- **Affected**: LC6500 OFDM wireless module firmware, package `wireless_ofdm_lc6500.zip` (`system.new.dat` SHA-256 `e153a410b5b75bd0234e4602ea46ba39ec79446cfdc7f2f69858cd0879ecc7a9`; boot ramdisk file below)
- **Component**: `/www/cgi-bin/upload-ofdm-fw` in the boot ramdisk (SHA-256 `5afb88c24bc36efff0098374bef355ebd8d35cb294b6849db541da67a7e87055`), served by the module's busybox httpd
- **Class**: CWE-306 Missing Authentication for Critical Function
- **CVSS v3.1**: 8.8 AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

## Summary

The LC6500 wireless module (the OFDM image-transmission radio of the drone, Leadcore LC1860 platform, Android 6.0.1) ships a CGI script in its boot ramdisk that accepts firmware uploads from the network without any authentication:

```sh
#!/system/bin/sh
# upload binary by curl : curl --header "Content-Type:application/octet-stream" \
#   --data-binary @local-firmware-file  http://busybox-httpd-server:8099/cgi-bin/upload-ofdm-fw
if [ "$REQUEST_METHOD" = "POST" ]; then
    if [ "$CONTENT_LENGTH" -gt 0 ]; then
    cat - > /data/local/wireless_ofdm_lc6500.zip;
    fi
fi
```

The script - including the URL and port in its own comment - writes the raw POST body to `/data/local/wireless_ofdm_lc6500.zip`. That exact path is the OTA source file of `/system/bin/ota_ofdm` (SHA-256 `1c1968e9ccc71c52a04bddf927a2dfe874db019389ae0fa9e5d10d52038bade7`), the OTA handler of the module, which on the next OTA cycle feeds the package into the radio module update (`ota-rtk`) and into the module's own recovery-based update (`--update_package=...`, see [finding 2](02-lc6500-ota-crc-and-public-testkey.md) for the integrity weaknesses of that path).

There is no authentication, token, pairing check or any other access control in front of the endpoint: any client that can reach the module's HTTP server can replace the firmware package that the drone will flash into its image-transmission radio. The wireless module serves the drone's data link, so the endpoint is exposed to the drone's wireless network.

## Evidence

Both files are taken verbatim from the vendor download package:

- ramdisk `/www/cgi-bin/upload-ofdm-fw` - shown above in full (it is the complete script).
- `/system/bin/ota_ofdm` strings that reference the written file as its OTA source:

```
/data/local/
wireless_ofdm_lc6500.zip
wireless_ofdm_lc6500_bak.zip
recvOTAFile start, file %s!
--update_package=%s
/cache/recovery/command
Device will reboot to recovery and do ota and then reboot to new version
reboot recovery
rm /data/rtk_log
ota-rtk -d %s -p %s > /data/rtk_log
```

## Remediation

Require an authenticated, vendor-controlled session for firmware uploads (or remove the HTTP upload path and deliver OFDM updates only through signed, vendor-operated channels); verify uploaded packages cryptographically before they are used as OTA input (see [finding 2](02-lc6500-ota-crc-and-public-testkey.md)).
