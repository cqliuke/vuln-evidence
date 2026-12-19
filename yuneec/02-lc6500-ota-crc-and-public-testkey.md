# Yuneec LC6500 wireless module - OTA packages are checked by CRC only and the recovery image accepts the public AOSP test key

- **CVE ID**: pending
- **Vendor**: Yuneec International - https://www.yuneec.com/ (download center: https://yuneec.com/downloads/)
- **Affected**: LC6500 OFDM wireless module firmware, package `wireless_ofdm_lc6500.zip` (`system.new.dat` SHA-256 `e153a410b5b75bd0234e4602ea46ba39ec79446cfdc7f2f69858cd0879ecc7a9`; `ro.build.fingerprint=Leadcore/full_LC6500/LC6500:6.0.1/MRA58K/196:user/test-keys`)
- **Components**: `/system/bin/ota_ofdm` (SHA-256 `1c1968e9ccc71c52a04bddf927a2dfe874db019389ae0fa9e5d10d52038bade7`); `/system/etc/recovery-resource.dat` (key list inside)
- **Class**: CWE-347 Improper Verification of Cryptographic Signature
- **CVSS v3.1**: 8.1 AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H (attack complexity High only because the OTA transfer runs over the proprietary MAVLink transport; the package file itself can be placed by finding [1](01-lc6500-unauthenticated-ota-upload.md) with no special access)

## Summary

Two independent weaknesses make the OTA path of the LC6500 wireless module accept attacker-controlled firmware:

**1. The OTA file transfer verifies integrity with a plain CRC32 only.** The decompiled receive thread of `ota_ofdm` computes a table-driven CRC32 over the received bytes and compares it against the CRC field in the file header - there is no signature, MAC or key anywhere in the transfer:

```
crc c++ result is:%08x
crc in file head is:%08x
error:crc check fail
```

The CRC check (Ghidra decompilation of `FileTransor::recvThread`, snippet in the proof section) updates `table[(byte ^ crc) & 0xff] ^ (crc >> 8)` per received byte and afterwards the caller compares the computed value with the header value. A matching CRC can be produced by any sender - it protects against transmission errors, not against attackers.

**2. The recovery image verifies OTA packages with the public AOSP test key.** `ota_ofdm` finishes an update by writing `--update_package=<path>` into `/cache/recovery/command` and rebooting into recovery ("Device will reboot to recovery and do ota and then reboot to new version"). The verification keys of that recovery ship in `/system/etc/recovery-resource.dat`. Its `keys` file is the Android `RSAPublicKey` structure with a 2048-bit modulus; reconstructing the modulus from the structure and comparing it with the AOSP `testkey.x509.pem` certificate shows they are **byte-identical**:

```
recovery-key modulus (first 16 bytes): D6931904DEC60B24B1EDC762E0D9D825
AOSP testkey modulus (first 16 bytes): D6931904DEC60B24B1EDC762E0D9D825
```

The matching private key (`testkey.pk8`) is published in the Android Open Source Project repository. The build fingerprint confirms the image was signed with test keys (`...:user/test-keys`). Consequently an OTA package signed with the public AOSP test key passes the recovery's signature verification, and a package placed through [finding 1](01-lc6500-unauthenticated-ota-upload.md) (or through the MAVLink OTA transfer) leads to arbitrary code execution with root privileges in the recovery environment - a persistent, full compromise of the drone's image-transmission radio module.

## Evidence (key comparison)

Reconstruction of the modulus from `/system/etc/recovery-resource.dat!keys` (the `RSAPublicKey` text structure with decimal words) and comparison against the public AOSP test key certificate:

- recovery key: 64 words / 2048 bits, modulus sha-256 `9be0d75bd0a4947485e874b0b8ca5be4...`
- AOSP testkey: modulus sha-256 identical; the certificate stored at `build/target/product/security/testkey.x509.pem` in the AOSP repository, private key `testkey.pk8` next to it.

## Evidence (CRC-only receive thread, Ghidra decompilation excerpt of `/system/bin/ota_ofdm`)

```c
/* FileTransor::recvThread - receives the OTA file over the link, computes CRC32 */
__size = LinkRingBuffer::read(..., abStack_202c, 0x2000);
fwrite(abStack_202c, __size, 1, *(FILE **)(param_1 + 8));
uVar7 = *(uint *)(param_1 + 0x30);
pbVar3 = abStack_202c;
sVar5 = __size;
do {
    sVar5 = sVar5 - 1;
    uVar7 = *(uint *)(iVar11 + ((*pbVar3 ^ uVar7) & 0xff) * 4) ^ uVar7 >> 8;
    pbVar3 = pbVar3 + 1;
} while (sVar5 != 0);
*(uint *)(param_1 + 0x30) = uVar7;   /* running CRC32, later compared to header value */
```

`FileTransor::recvOTAFile` / `OfdmOta::_otaSelf` then write `/cache/recovery/command` with `--update_package=%s` and call `system("reboot recovery")`. No signature verification exists between the CRC check and the recovery hand-off.

## Remediation

Sign OTA packages with a vendor-controlled key and verify them before writing any sub-image; replace the recovery verification key with a vendor key (never the public AOSP test key); drop the CRC-only path; require authentication for the upload channel (see [finding 1](01-lc6500-unauthenticated-ota-upload.md)).
