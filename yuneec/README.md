# Yuneec drone wireless module and gimbal camera firmware - security findings

Public evidence pages for vulnerabilities found in Yuneec drone firmware components. The issues were reported to the vendor and submitted for CVE assignment.

**Vendor**: Yuneec International - https://www.yuneec.com/ - firmware download center: https://yuneec.com/downloads/

**Affected components** (all retrieved from the vendor's public download center, 2026-12-19):

| Component | Package (vendor download) | Identity | Key file SHA-256 |
|---|---|---|---|
| LC6500 OFDM (image transmission) wireless module | `wireless_ofdm_lc6500.zip` | Android 6.0.1, `ro.build.fingerprint=Leadcore/full_LC6500/LC6500:6.0.1/MRA58K/196:user/test-keys`, build date 2021-03-11 | `system.new.dat` `e153a410b5b75bd0234e4602ea46ba39ec79446cfdc7f2f69858cd0879ecc7a9` |
| E90x gimbal camera | E90x `firmware.bin` (Ambarella platform, Linux 4.4.13 aarch64, SquashFS built 2021-05-11) | rootfs image | `6d891147300e56cdf9d7325aa30fa31a6666c13fff2fd378dbd21a326d4598d0` |
| E10Tx gimbal camera | E10Tx `firmware.bin` (same web server stack) | rootfs image | `e939e6fab3273a8bf9153b288f0704beb9ab3456f2b042b337e98f9b34db2fda` |
| E30Z gimbal camera | E30zx `firmware.bin` (HiSilicon platform, Linux 3.18.20, JFFS2 rootfs built 2021-05-07) | rootfs image | `dba88a5c44697bc5be952b72c197baf692bcd33f5b7cbe82b2ed859aabb27b78` |

**Testing**: static analysis of the firmware images plus isolated-lab runtime verification of the vendor scripts (Linux container). No device was touched.

## Findings

| # | Finding | CWE | Page |
|---|---|---|---|
| 1 | LC6500: unauthenticated firmware-upload endpoint for the OFDM radio module | CWE-306 | [01-lc6500-unauthenticated-ota-upload.md](01-lc6500-unauthenticated-ota-upload.md) |
| 2 | LC6500: OTA update integrity is CRC-only and the recovery image verifies packages with the publicly available AOSP test key | CWE-347 | [02-lc6500-ota-crc-and-public-testkey.md](02-lc6500-ota-crc-and-public-testkey.md) |
| 3 | E90x / E10Tx: unauthenticated upload CGI with path traversal allows arbitrary file writes as root | CWE-22 | [03-e90x-upload-cgi-path-traversal.md](03-e90x-upload-cgi-path-traversal.md) |
| 4 | E90x: SSH host private keys shipped inside the public firmware download | CWE-321 | [04-e90x-ssh-host-keys-in-firmware.md](04-e90x-ssh-host-keys-in-firmware.md) |
| 5 | LC6500: production image is a debug build with ADB enabled by default | CWE-489 | [05-lc6500-debug-build-adb.md](05-lc6500-debug-build-adb.md) |
| 6 | E30Z: telnet daemon started unconditionally with the HiSilicon SDK blank root password; serial console auto-login as root | CWE-1391 | [06-e30z-telnetd-blank-root.md](06-e30z-telnetd-blank-root.md) |

CVE IDs: pending.

## Vendor notification

Timeline (CST, UTC+8) - all events on 2026-12-19:

- 10:57 - report sent to support@yuneec.com; that address does not exist and the message bounced (554 RCPT does not exist).
- 14:20 - consolidated report resent to eucs@yuneec.com / uscs@yuneec.com / contact@yuneec.com; all three bounced with "554 RCPT does not exist" (verified by SMTP RCPT probing: every generic yuneec.com address is rejected by the mail server).
- 15:05 - SMTP RCPT probing identified exactly one accepting address on the domain: ran.xu@yuneec.com (the general contact of Yuneec Europe published in Yuneec's support channels, Tel. +49 4191 7013102).
- 15:10 - consolidated report (all six findings) delivered to ran.xu@yuneec.com.
- No response from the vendor so far. Delivery receipts are retained.

Findings 1-4 were submitted for CVE assignment on the same day; finding 5 was submitted the same day; finding 6 will be submitted as soon as a queue slot is available.
