# FIMI X8 SE / X8 Mini repeater modules - unauthenticated root shell over telnet

- **CVE ID**: pending
- **Vendor**: FIMI - https://www.fimi.com/ (download center: https://www.fimi.com/cn/download.html)
- **Affected** (relay/repeater module firmware packages from the vendor download center):
  - X8 SE repeater `upgrade_x8s2_relay_v2009b.zip` (rootfs `x8h_all_fw.bin` SHA-256 `afb28eb7b65298ef832e1df3c86ba2924b8e0cfa977879675c0b0b578f9db958`)
  - X8 SE 2022 repeater and X8 Mini repeater `upgrade_X8Mini_RELAY_V3003A.zip` (rootfs `x8m_all_fw.bin` SHA-256 `65601c4a2d6351adc2c6f808724dc0d7d879068d8956ad9c00701576dec2626f`)
  - the telnet configuration is identical in all three images (same file hashes, see below)
- **Component**: OpenWrt QSDK ("FiMi QCA9558.LN", Linux 3.3.8 MIPS32 BE) - `/etc/rc.d/S50telnet` (enabled), `/etc/init.d/telnet` (SHA-256 `8576a6a6700b172812acdd0279934ca3b0b8db2e3aa4c6d2caa906d0e7d1b37e`), `/bin/login.sh` (SHA-256 `3ac38b0e3fed2ac2b809753e5b469cac26e81a283580a18794bbaefc272961d7`), `/etc/shadow` (SHA-256 `f6dfefd9f91a07932fb29521213db509495aa091ff20521573e9b1d0b02010a5`)
- **Class**: CWE-1391 Use of Weak Credentials (no root password on a device that starts a telnet daemon)
- **CVSS v3.1**: 8.8 AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

## Summary

The repeater (image-transmission relay) modules ship a production OpenWrt build in its default development state:

1. `/etc/shadow` contains `root:x:0:0:99999:7:::` - the root password field is the literal `x`, i.e. no password is set (OpenWrt's marker for "password unset").
2. `/etc/rc.d/S50telnet` is enabled, and `/etc/init.d/telnet` starts the telnet daemon when root has no password:
   ```sh
   has_root_pwd() { local pwd=$([ -f "$1" ] && cat "$1"); pwd="${pwd#*root:}"; pwd="${pwd%%:*}"
                    test -n "${pwd#[\!x]}" }
   start() {
       if ( ! has_ssh_pubkey && ! has_root_pwd /etc/passwd && ! has_root_pwd /etc/shadow ) || ...
       then service_start /usr/sbin/telnetd -l /bin/login.sh; fi
   }
   ```
   With the shipped shadow (`root:x:...`), the start condition is met and `telnetd` (applet of the shipped BusyBox) listens on all interfaces and hands connections to `/bin/login.sh`.
3. `/bin/login.sh` is the stock OpenWrt login helper: with a password-less root it prints the "Use 'passwd' ..." banner and executes `/bin/ash --login` - **any telnet client gets a root shell without entering credentials**.

The vendor BusyBox (`/bin/busybox`, MIPS32 BE) contains the `telnetd` applet that the script starts. Anyone in radio range of the repeater's Wi-Fi network obtains a root shell on the drone's image-transmission module.

## Evidence (lab run, vendor scripts executed verbatim)

The vendor BusyBox and telnetd are MIPS BE binaries that cannot execute on the arm64 test host; the vendor's decision script and `/bin/login.sh` were therefore executed verbatim with a standard POSIX shell in a container (only the interpreter was substituted - the tested code is the vendor's; the only untested piece is the stock BusyBox telnetd daemon itself, whose behaviour - listen on 0.0.0.0:23 and hand the connection to the `-l` handler - is BusyBox standard semantics):

```
##### [0] samples
   8576a6a6...1b37e  /ro/etc/init.d/telnet      3ac38b0e...272961d7  /ro/bin/login.sh
   f6dfefd9...2010a5  /ro/etc/shadow             1520e81b...653b93f0c48  /ro/bin/busybox
##### [T1] vendor start-condition check (vendor /etc/shadow verbatim: root:x:0:0:99999:7:::)
   判定结果: root 无口令 -> 满足 service_start /usr/sbin/telnetd -l /bin/login.sh 的启动条件
##### [T2] vendor /bin/login.sh executed verbatim, session input: id / head /etc/shadow / busybox
 === IMPORTANT ============================
  Use 'passwd' to set your login password
  this will disable telnet and enable SSH
 ------------------------------------------
uid=0(root) gid=0(root) groups=0(root),0(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel),...
root:x:0:0:99999:7:::
```

The vendor banner itself confirms the factory state ("Use 'passwd' ... this will disable telnet").

## Remediation

Disable telnetd in production builds and set a per-device root password (or lock the account); ship the production build in production state instead of the development default.
