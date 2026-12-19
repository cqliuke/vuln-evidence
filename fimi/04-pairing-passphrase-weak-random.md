# FIMI X8 Tele / Mini 3 / X8 Pro 2025 - Pairing passphrase generated from a 15-bit random value

- **CVE ID**: pending
- **Vendor**: FIMI - https://www.fimi.com/ (download center: https://www.fimi.com/cn/download.html)
- **Affected**: FIMI X8 Tele camera firmware V1109D and Mini 3 camera firmware V1011B (`x8d_all_fw.bin`, SHA-256 `5ac46201a9e644e8b048006c1d426c5e4705c41f82e588f270910e5663fb6c03`); X8 Pro 2025 camera firmware V2005A (SHA-256 `2cc78ed485926a2f8e748ae20da6a128cc398a68fda75bfa82a25e2b489c095c`) - identical `/app/bin/wifi_service`
- **Class**: CWE-338 Use of Cryptographically Weak Pseudo-Random Number Generator
- **CVSS v3.1**: 6.5 AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Vendor contact**: support@fimi.com, 2026-12-19 (see the [index page](README.md#vendor-notification))

## Summary

The function `hi1102a_private_pairing()` in `/app/bin/wifi_service` generates the long-lived WPA2 passphrase of the paired link with

```sh
local new_passphrase="$(echo "$RANDOM"|md5sum|cut -c 0-32)"
res="$($HOSTAPD_CLI_EXE -iwlan0 set wpa_passphrase $new_passphrase)"
```

BusyBox `$RANDOM` yields a 15-bit value (0-32767), so the passphrase is always one of 32768 values `md5("<n>\n")` for `n` in `0..32767`. An attacker who passively captures one WPA2 handshake or a single PMKID of the paired link can recover the passphrase offline by enumerating the space; with the passphrase and a cloned remote-controller MAC the attacker can join the paired link and decrypt its traffic.

## Evidence (lab run)

Part 1 - the vendor script was executed with the vendor BusyBox (only `hostapd_cli` was replaced by a stub that prints the new passphrase). Part 2 - the captured PMKID was computed from the real passphrase with the standard WPA algorithm to simulate a passive capture, then recovered by brute force.

```
[*] passphrase printed by the vendor script (wifi_service match): b43a84c4dc74c3c750afeaabd1c3d21a (len=32)
[+] [forensics] passphrase == md5("8357\n")  -> $RANDOM was 8357 when it was generated, i.e. inside the 2^15 space
[*] simulated captured PMKID (SSID=Drone_112233, AP=00:5e:32:5e:73:e4, STA=02:11:22:33:44:55) = b995338849264b598b2c66e3dded56303750b41d
[+] [attack] hit after 0.2 s (candidate $RANDOM=8357) -> recovered passphrase = b43a84c4dc74c3c750afeaabd1c3d21a (matches the real passphrase)
[*] [worst case] exhaustive search of all 32768 candidates took 4.7 s (8 processes, PBKDF2-HMAC-SHA1, 4096 iterations each)
```

## Remediation

Derive the passphrase from at least 16 bytes read from `/dev/urandom`; never use `$RANDOM` for key material.
