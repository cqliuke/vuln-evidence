# Yuneec E90x gimbal camera - SSH host private keys shipped inside the public firmware download

- **CVE ID**: pending
- **Vendor**: Yuneec International - https://www.yuneec.com/ (download center: https://yuneec.com/downloads/)
- **Affected**: E90x gimbal camera firmware (`firmware.bin` SHA-256 `6d891147300e56cdf9d7325aa30fa31a6666c13fff2fd378dbd21a326d4598d0`)
- **Components**: `/etc/ssh/ssh_host_rsa_key`, `ssh_host_ecdsa_key`, `ssh_host_ed25519_key`, `ssh_host_dsa_key`, `ssh_host_key` (OpenSSH 6.8p1, `/usr/sbin/sshd` SHA-256 `5949a1c6c54c7aa537c238c5a6a526ad9ae4ce05801831813aa2768d02f01ef2`), `/etc/dropbear/dropbear_rsa_host_key`, `/etc/dropbear/dropbear_dss_host_key`
- **Class**: CWE-321 Use of Hard-coded Cryptographic Key
- **CVSS v3.1**: 7.4 AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N

## Summary

The firmware image of the E90x gimbal camera contains the camera's SSH **host private keys** in plain PEM format - RSA, ECDSA, ED25519, DSA and SSH1-RSA - as well as two dropbear-format host keys:

```
/etc/ssh/ssh_host_rsa_key       -----BEGIN RSA PRIVATE KEY-----      (1675 bytes)
/etc/ssh/ssh_host_ecdsa_key     -----BEGIN EC PRIVATE KEY-----       (227 bytes)
/etc/ssh/ssh_host_ed25519_key   -----BEGIN OPENSSH PRIVATE KEY-----  (411 bytes)
/etc/ssh/ssh_host_dsa_key       -----BEGIN DSA PRIVATE KEY-----      (672 bytes)
/etc/ssh/ssh_host_key           SSH PRIVATE KEY FILE FORMAT 1.1      (979 bytes)
/etc/dropbear/dropbear_rsa_host_key                                  (459 bytes)
/etc/dropbear/dropbear_dss_host_key                                  (427 bytes)
```

`/etc/init.d/S50sshd` starts `/usr/sbin/sshd` (OpenSSH 6.8p1) when an SD card containing a `remote` port file is present; `sshd_config` leaves `PermitRootLogin` at its default (`yes`).

Because the private host keys are identical for every camera running this firmware and are publicly downloadable, an attacker can

- impersonate any camera of this model in an SSH server role (machine-in-the-middle of SSH connections towards the camera, defeating the host-key trust model completely - clients that accepted a camera once will also accept the attacker), and
- passively decrypt or actively intercept SSH sessions established against any affected camera using the known server keys.

The keys are shipped in the same SquashFS image that is distributed on the vendor's download page, so no access to a physical device is required.

## Remediation

Generate SSH host keys on the device at first boot (or per unit in the factory) and remove them from the firmware image; keep only a single key type; treat host keys as per-device secrets.
