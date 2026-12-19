# FIMI X8 Tele / Mini 3 camera firmware - security findings

Public evidence pages for vulnerabilities in FIMI drone camera firmware. The issues were reported to the vendor and submitted for CVE assignment.

**Vendor**: FIMI (Fimi Technology) - https://www.fimi.com/ - firmware download center: https://www.fimi.com/cn/download.html

**Affected firmware** (as published by the vendor, retrieved 2026-12-19):

| Product | Package | Camera firmware file | SHA-256 |
|---|---|---|---|
| FIMI X8 Tele | `upgrade_X8Tele_CAM_V1109D.zip` (camera firmware V1109D) | `x8d_all_fw.bin`, 28,299,799 bytes | `5ac46201a9e644e8b048006c1d426c5e4705c41f82e588f270910e5663fb6c03` |
| FIMI Mini 3 | `upgrade_X8Mini3_CAM_V1011B.zip` (camera firmware V1011B) | identical file (same hash) | identical |

Hashes of the components exercised in the tests (X8 Tele / Mini 3):

| File | SHA-256 |
|---|---|
| `/app/bin/fmlink_service` | `dd2ce53e33a83d19fb642bf0250e3088cc06f3c801fa0835e41253ed239e27c5` |
| `/app/bin/wifi_service` | `c77fcbc72a5dea8d7520d24f43c5e043d55f967bd04063b153314c3c3cd65fb2` |
| `/bin/busybox` (BusyBox v1.34.1) | `f36cbee56facb4837f57136f5afa44dd4cf6570d57339e291a2c0a2977f9cb57` |

**Vendor contact**: support@fimi.com, notified on 2026-12-19 (see below).

**Testing**: all tests were run on the firmware images in an isolated lab (arm64 Linux container, chroot into the extracted root file system, vendor binaries and scripts used as shipped). No device other than the lab was touched.

## Findings

| # | Finding | CWE | Page |
|---|---|---|---|
| 1 | Missing authentication in the fmlink control protocol (UDP 8888) | CWE-306 | [01-fmlink-udp-missing-authentication.md](01-fmlink-udp-missing-authentication.md) |
| 2 | Blank root password on the camera's FTP server | CWE-1391 | [02-ftp-blank-root-password.md](02-ftp-blank-root-password.md) |
| 3 | Hard-coded Wi-Fi passphrase | CWE-798 | [03-wifi-hardcoded-passphrase.md](03-wifi-hardcoded-passphrase.md) |
| 4 | Pairing passphrase generated from a 15-bit random value | CWE-338 | [04-pairing-passphrase-weak-random.md](04-pairing-passphrase-weak-random.md) |

CVE IDs: pending.

## Vendor notification

![Sent notification to support@fimi.com on 2026-12-19 10:25](img/vendor-notification-20261219.png)

Timeline (CST, UTC+8):

- 2026-12-19 10:25 - initial report to support@fimi.com ("FIMI X8 series camera firmware - security report: Wi-Fi default passphrase, blank root password, unsigned firmware packages"): findings 2, 3 and 4 of this page, plus the unsigned firmware packages and legacy models.
- 2026-12-19 11:48 - supplement with finding 1 (fmlink control protocol).
- No response from the vendor so far.
