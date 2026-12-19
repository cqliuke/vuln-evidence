# Yuneec LC6500 wireless module - production image is a debug build with ADB enabled by default

- **CVE ID**: pending
- **Vendor**: Yuneec International - https://www.yuneec.com/ (download center: https://yuneec.com/downloads/)
- **Affected**: LC6500 OFDM wireless module firmware, package `wireless_ofdm_lc6500.zip` (boot ramdisk `boot.img` SHA-256 `f922083e8f1061288709f25491fe646781b39d05edf0d0ca55b960546a75c8ef`; `ro.build.fingerprint=Leadcore/full_LC6500/LC6500:6.0.1/MRA58K/196:user/test-keys`, build date 2021-03-11)
- **Component**: ramdisk `default.prop` (`ro.debuggable=1`, `persist.sys.usb.config=rndis,serial,adb`), `init.leadcoreinnopower.rc`
- **Class**: CWE-489 Active Debug Code
- **CVSS v3.1**: 6.8 AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (physical/USB access; the module is mounted in the drone with a USB connection to the flight computer)

## Summary

The production firmware of the LC6500 wireless module is built as a debug image:

```
# default.prop (boot ramdisk)
ro.secure=1
ro.debuggable=1
persist.sys.usb.config=rndis,serial,adb
ro.bootimage.build.fingerprint=Leadcore/full_LC6500/LC6500:6.0.1/MRA58K/196:user/test-keys
```

Consequences, all from the shipped vendor files:

- `persist.sys.usb.config=rndis,serial,adb` starts **adbd and a RNDIS network adapter by default** whenever the module boots with its USB connection (the module's standard mounting inside the aircraft).
- `ro.debuggable=1` allows `adb root` to restart adbd with **root privileges**, giving unrestricted access to the module's Android system - file system, firmware files (including the OTA source directory described in [finding 1](01-lc6500-unauthenticated-ota-upload.md)), and the wireless configuration.
- The build fingerprint confirms the image is signed with the **public AOSP test keys** (`:user/test-keys`), so the device also accepts system updates signed with those public keys (see [finding 2](02-lc6500-ota-crc-and-public-testkey.md)).

An attacker with brief physical access to the aircraft (or to the module's USB port) obtains a root shell over ADB without any credential and can persistently modify the module. On the H520 platform the wireless module is a separate unit connected over USB, which makes the USB surface reachable without opening sealed enclosures.

## Remediation

Ship production builds with `ro.debuggable=0`, production signing keys, and `persist.sys.usb.config=none` (or adb gated behind a factory-only trigger); remove the development defaults from production images.
