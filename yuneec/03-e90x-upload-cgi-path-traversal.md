# Yuneec E90x / E10Tx gimbal cameras - unauthenticated upload CGI with path traversal allows arbitrary file writes as root

- **CVE ID**: pending
- **Vendor**: Yuneec International - https://www.yuneec.com/ (download center: https://yuneec.com/downloads/)
- **Affected**:
  - E90x gimbal camera firmware (`firmware.bin` SHA-256 `6d891147300e56cdf9d7325aa30fa31a6666c13fff2fd378dbd21a326d4598d0`, Ambarella platform, Linux 4.4.13 aarch64, SquashFS built 2021-05-11)
  - E10Tx gimbal camera firmware (`firmware.bin` SHA-256 `e939e6fab3273a8bf9153b288f0704beb9ab3456f2b042b337e98f9b34db2fda`) - the CGI script is byte-identical (`a3d57691d7f3af879ddd3ec38a120bc64df62aeeb72327608e2be6400196e8be` in both images)
- **Component**: `/webSvr/web/cgi-bin/upload`, executed as `/bin/sh` by the camera's lighttpd; `lighttpd.conf` maps `/cgi-bin` to this script; `/etc/init.d/S50lighttpd` starts lighttpd **without dropping privileges** (no `-u` option), so the script runs as root
- **Class**: CWE-22 Path Traversal (write) combined with CWE-434 Unrestricted Upload of File with Dangerous Type
- **CVSS v3.1**: 9.8 AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H

## Summary

The camera web server exposes an upload endpoint that the vendor's own comment documents as an unauthenticated curl one-liner:

```sh
# curl -F "image=@$HOME/autopilot.yuneec" -H "Expect:" http://192.168.42.1/cgi-bin/upload
```

The script validates only the uploaded file's base name (`[0-9a-zA-Z\-_.]`), but when the request carries the `File-Path` header (accepted for `File-Type: ppk`), the destination directory is taken verbatim from the header:

```sh
if [ "$REQUEST_METHOD" = "POST" ] && [ "$HTTP_FILE_PATH" ] && [ "$HTTP_FILE_TYPE" = "ppk" ]; then
    ...
    save_file_without_size $HTTP_FILE_PATH      # $1 -> FILEPATH="$SDCARD_PATH/DCIM/$1"
    ...
    mv $TMPOUT.1 $FILENAME                      # write outside the SD card
```

`$HTTP_FILE_PATH` is never validated, so `File-Path: ../../..` escapes the SD card mount and `mv` (running as root) writes attacker-controlled content anywhere on the camera's file system whose directory already exists - e.g. `/etc`, `/etc/init.d`, the web server root, or the location of the firmware helper that the camera executes at boot (`/usr/local/bin/user_uncompress`, started by `/etc/init.d/S82tail`). The camera exposes this web server on the wireless network it creates for the ground link, so any device in radio range can reach it.

## Evidence (runtime, vendor script unmodified)

The vendor `upload` script (SHA-256 `a3d57691d7f3af879ddd3ec38a120bc64df62aeeb72327608e2be6400196e8be`) was executed in a Linux container against a copy of the camera's root file system; only the vendor `ync_test` helper (hardware detection) was stubbed to report the E90 platform, which selects the vendor's own `SDCARD_PATH=/tmp/SD0` branch. The camera's SD-card mount point was reproduced at `/tmp/SD0`.

```
##### [1] vendor upload CGI (unmodified)
   a3d57691d7f3af879ddd3ec38a120bc64df62aeeb72327608e2be6400196e8be  /cam/webSvr/web/cgi-bin/upload
##### [T1] control: upload without File-Path header
   CGI: OK / Status: 200
   SD card listing: normal.ppk  (content "legit-upgrade-payload-AAAA")   <- stays inside /tmp/SD0
##### [T2] attack: File-Path = "../../.."  (File-Type: ppk)
   CGI: OK / Status: 200
   camera /etc listing now contains:
     -rw-r--r-- 1 root root 26 /etc/evil.ppk
     content: ATTACKER-WROTE-THIS-BE9F1C                       <- written outside the SD card as root
```

Full log: the run is documented in the submission and available on request. Lighttpd's start script (`S50lighttpd`) uses `start-stop-daemon ... --exec /usr/sbin/lighttpd -- -f /etc/lighttpd/lighttpd.conf` with no user switch, confirming the write happens as root; a root-owned write to paths that the camera executes or parses (boot scripts, the dropbear/OpenSSH key directory, `/etc/shadow`, the web root) turns this into persistent root code execution on the camera.

## Remediation

Validate the destination path server-side (reject `..`, restrict to the SD card directory); authenticate the upload endpoint; run the web server and CGI handlers as an unprivileged user; keep the SD card the only writable destination for media and firmware files.
