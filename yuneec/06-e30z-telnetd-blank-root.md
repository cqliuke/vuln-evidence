# Yuneec E30Z gimbal camera - telnet daemon started unconditionally with the HiSilicon SDK blank root password

- **CVE ID**: pending
- **Vendor**: Yuneec International - https://www.yuneec.com/ (download center: https://yuneec.com/downloads/)
- **Affected**: E30Z gimbal camera firmware package `E30zx/firmware.bin` (SHA-256 `dba88a5c44697bc5be952b72c197baf692bcd33f5b7cbe82b2ed859aabb27b78`; inner JFFS2 rootfs `rootfs.sq` SHA-256 `6fada8821b342823bd3417b170615c3900b605e5f53fc7d423e1925a6b6cc0ed`, HiSilicon platform, Linux 3.18.20, built 2021-05-07). The rootfs template is shared with the CGO3+ / E50 camera builds (the same script family selects the SD path per platform), so those images likely ship the same state.
- **Component**: `/etc/init.d/S80network` (SHA-256 `305cfdbe1bb86280ad31e7b8a6e0864d17f2ba352eb642a37e9bbc6d087a29db`), `/etc/passwd` (SHA-256 `5109aeb67185a6223c034873323429f73dbb56d9f1cf88c4befa9a57bbf3d9f5`), `/etc/passwd-` (SHA-256 `5c0a7b7c089cf882ccd1e55a10c70be0f0d86dd9949caf0126e1971d109c1e97`), `/etc/inittab` (SHA-256 `4e7167b7f808db906ceecbc451d75f9a539a5ef48d1f7306bad9dbb14d455d53`), `/usr/sbin/telnetd` (SHA-256 `8c11f027bc02c2a089dbe723f7d0cd4cbc844a3ceb4f7929cea90d9bb4090459`)
- **Class**: CWE-1391 Use of Weak Credentials
- **CVSS v3.1**: 8.8 AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

## Summary

The E30Z camera ships in factory/development state on two independent access paths:

**1. Telnet daemon started unconditionally with a blank root password.** `/etc/init.d/S80network` ends with a bare `telnetd` call - unlike the stock OpenWrt script used elsewhere, there is **no** "root has a password" condition; the daemon starts on every boot and listens on all interfaces. The root account uses the HiSilicon SDK default credential:

```
/etc/passwd :  root:$1$$qRPK7m23GJusamGpoGLby/:0:0::/root:/bin/sh
/etc/passwd-:  root:ab8nBoH3mb8.g:0:0::/root:/bin/sh      <- SDK backup file
```

The `$1$$qRPK7m23GJusamGpoGLby/` hash is md5crypt of an **empty** password (verified with passlib against the exact vendor hash; it is the same hash found in other HiSilicon SDK based devices). The backup file's hash is `crypt("helpme")` - the HiSilicon SDK sample rootfs default. BusyBox telnetd (this build ships a standalone `/usr/sbin/telnetd`) accepts the login with an empty password, so **any client of the camera's network obtains a root shell without credentials**. Default addresses from the vendor scripts: `192.168.241.1` on eth0, `192.168.42.1` on wlan0.

**2. Serial console auto-login as root.** `/etc/inittab` respawns

```
::respawn:/sbin/getty -L ttyS000 115200 vt100 -n root -I "Auto login as root ..."
```

so connecting to the board's UART gives an immediate root shell without credentials.

## Evidence

- Vendor `S80network` executed logic: the script configures the interface and then runs `telnetd` unconditionally (verbatim last line shown above; the full script is in the vendor package).
- Password verification with passlib (self-tested against known plaintexts): `md5_crypt("") == $1$$qRPK7m23GJusamGpoGLby/` -> True; `des_crypt("helpme") == ab8nBoH3mb8.g` -> True.
- The vendor `lighttpd` (started by `/etc/init.d/S91autorun`, document root `/sdcard/DCIM`, `mod_auth` present but **commented out**) runs on the same network with the unauthenticated `/cgi-bin/upload` media-upload endpoint of the same script family.

## Remediation

Remove the unconditional `telnetd` call from boot scripts, lock the root account or set a per-device password in production, delete `/etc/passwd-` and the SDK default credentials, and disable the serial auto-login in production builds.
