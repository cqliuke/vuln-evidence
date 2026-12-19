# FIMI X8 Tele / Mini 3 - Missing authentication in the fmlink control protocol (UDP 8888)

- **CVE ID**: pending
- **Vendor**: FIMI - https://www.fimi.com/ (download center: https://www.fimi.com/cn/download.html)
- **Affected**: FIMI X8 Tele camera firmware V1109D and FIMI Mini 3 camera firmware V1011B (`x8d_all_fw.bin`, SHA-256 `5ac46201a9e644e8b048006c1d426c5e4705c41f82e588f270910e5663fb6c03`)
- **Component**: `/app/bin/fmlink_service` (SHA-256 `dd2ce53e33a83d19fb642bf0250e3088cc06f3c801fa0835e41253ed239e27c5`), running as root
- **Class**: CWE-306 Missing Authentication for Critical Function
- **CVSS v3.1**: 8.8 AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Vendor contact**: support@fimi.com, 2026-12-19 (see the [index page](README.md#vendor-notification))

## Summary

`fmlink_service` is the camera daemon that implements the "fmlink" control protocol - the path the mobile application uses to command the aircraft. It binds a UDP socket to `192.168.40.210:8888`, which is the camera's own address on the Wi-Fi network it creates (`/app/bin/wifi_service`: `NATIVE_IP="192.168.40.210"`; `/etc/udhcpd.conf` leases `192.168.40.20-199` to clients).

Datagrams are accepted from any source address: `socket_read_thread()` only writes a new peer address to the log ("Discover new connection devices IP:%s") and never compares it with anything. The only check before a message is queued is `fimilink_verify_msg()`:

| Check | Implementation | Nature |
|---|---|---|
| Magic byte `0xFE`, version field `4` | constant comparison | no key |
| CRC16 over the 10 header bytes | custom byte-wise CRC, init `0xFFFF` | no key |
| CRC32 over the payload | poly `0x04C11DB7`, MSB-first, init `0xFFFFFFFF` | no key |

There is no MAC, token or pairing state involved. `fmlink_msg_proc()` dispatches on the destination module id (byte 5 of the message):

| destid | Target |
|---|---|
| `0x0E` | the camera's link module itself (`proc_repeat_fmlink_msg` / `proc_repeat_set_func`) |
| `0x18` | Remote ID (Bluetooth broadcast) module |
| `0x02` `0x08` `0x0F` `0x11` `0x12` `0x16` | `push_data_to_fc()` - the frame is written verbatim to the flight-controller UART `/dev/ttyAMA1` (921600 baud) |
| `0x07` `0x0D` `0x10` | forwarded to the ground station / 4G side |
| `0x03` `0x04` `0x05` `0x0A` | passed to other camera processes through the internal IPC link |

Commands of group `0x0E` that can be triggered by any client:

| Message | Handler | Effect |
|---|---|---|
| `0x30` | `set_wireless_workmode` | change bandwidth/band and restart Wi-Fi; switching to 20/40/80 MHz also starts the FTP server (see finding 2) |
| `0x31` | `set_wireless_channel` | `wifi_service set_channel <n>` |
| `0x32` | `set_wireless_tx_rate` | `wifi_service tx_power <n>m` |
| `0x33`, `0x09` | `repeate_restart` | restart the Wi-Fi link |
| `0x0C` | `repeate_txpower_test` | factory TX test (`wifi_service fac tx_test`) |
| `0x06` | `set_native_macaddr` | rewrite the camera's Wi-Fi MAC address |
| `0x0E` | `set_wifi_module_type` | factory module marking |
| `0x08` `0x0D` `0x34` | status queries via `popen()` | information read |

## Evidence (lab run)

Environment: arm64 Linux container, chroot into the extracted root file system, vendor `fmlink_service`, `wifi_service`, BusyBox, `tcpsvd` and `ftpd` as shipped. The camera's AP address was assigned to an interface alias; the client address `192.168.40.20` is the first address of the DHCP range. The two UARTs were emulated with pseudo-terminals.

Lab patch (the only change, 4 bytes): `nb_netlink_create` calls `socket(AF_NETLINK, SOCK_RAW, 0x1A)` with a vendor-specific netlink protocol that does not exist on a mainline kernel, which made `repeat_service_init` skip the handler registration. The protocol number was changed to 16 (`NETLINK_GENERIC`) so that this presence check passes. Message parsing, checksums, dispatch and all handlers are the original vendor code (`cmp` shows exactly two differing bytes in the file).

Output (packet bytes removed until public disclosure):

```
##### [S] CRC self-test against a vendor heartbeat frame: header CRC16 ok, payload CRC32 ok
##### [1] vendor fmlink_service started (only the 4-byte patch above)
   process:   168 root     ./fmlink_service
   UDP socket (hex): D228A8C0:22B8            <- 192.168.40.210:8888
   TCP 21 listening: none (FTP not started)
##### [T1] control: datagram with a deliberately wrong payload CRC
   sent 24 bytes from 192.168.40.20 -> 192.168.40.210:8888
   TCP 21 listening: none
##### [T2] one datagram, source 192.168.40.20: destid 0x0E / group 0x0E / message 0x30 / bandwidth 20
   sent 24 bytes from 192.168.40.20 -> 192.168.40.210:8888
   TCP 21 listening: 00000000:0015            <- 0.0.0.0:21
   tcpsvd process:  336 root     tcpsvd 0 21 ftpd -w /app/sd/DCIM
   current bandwidth setting: WIFI_BANDWIDTH=20m
##### [T3] FTP: root + empty password
   banner: 220 Operation successful
   [0] login(root, empty password) -> 230 Operation successful
   [1] list -> ['100DRONE', 'DCIM-private.JPG']
   [2] download camera photo -> content: camera-private-photo-9c1d
   [3] upload ATTACKER_DROP.bin -> OK
   [4] overwrite DCIM-private.JPG -> OK
   [5] delete ATTACKER_DROP.bin -> OK
##### [T4] second datagram: group 0x0E / message 0x31 (set_wireless_channel) / channel 13
##### [T5] datagram with destid 0x02 and a marker in the payload, read on the device side of /dev/ttyAMA1:
   vendor heartbeat frames (src=0x0E -> dst=0x02) appear periodically: 2 frames, 27 bytes each (bytes removed)
   our datagram, containing the marker: 1 frame, 24 bytes (bytes removed until public disclosure)
##### [5] fmlink_service log
   [INFO]uart_init[244]:uart init success dev /dev/ttyAMA1 fd = 6 baudrate 921600
   [INFO]fc_service_start[542]:fc_service_start exit
   [INFO]socket_read_thread[338]:Discover new connection devices IP:192.168.40.20
   [ERROR]socket_read_thread[379]:fimilink_verify_msg error      <- only the control datagram (T1)
   [INFO]set_wireless_workmode[160]:set bandwidth 20m 2.4G wifi
   [INFO]repeate_restart[229]:repeate_restart
   [INFO]set_wireless_channel[211]:set channel 13
```

## Scope and limits

- The flight-controller firmware is encrypted and was not analysed. Confirmed is that arbitrary frames from any Wi-Fi client are relayed byte for byte into the flight-controller UART - the same path the application uses.
- X8 Pro 2025 V2005A contains the same handlers, but its `fmlink_service` only binds `192.168.42.210:8888` (USB network interface); there the port is reachable from a USB-connected host.
- The Wi-Fi network is protected only by a hard-coded passphrase (finding 3), so no credential beyond radio range is needed to reach the port.

## Remediation

Authenticate fmlink frames with a key established during RC/aircraft pairing and verify it in `socket_read_thread()` before queueing; accept messages only from the paired peer; do not forward Wi-Fi-sourced frames to the flight-controller UART; disable factory-test commands in production builds.
