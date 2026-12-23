# re0link

Two Reolink firmware bugs, reported to Reolink in December 2026. Both
reproduce from public firmware; the first also runs live against an E1 Pro.

## 1. Unsigned firmware update (CWE-347)

The E1 Pro updater accepts a `.pak` after checking only three things: the pak
magic, a board-ID string, and a CRC-32. There is no signature check and no
secure boot on the `app` partition. The per-section flash rule is "version
differs", so the same path also downgrades to any older build (no
anti-rollback).

Target: E1 Pro, hardware `IPC_NT1NA45MP`, firmware `v3.1.0.4417_2412122130`
(Novatek NA51089, Linux 4.19.91).

`root.py` rebuilds the stock pak's `app` partition with a 1 KB static telnetd
and uploads it through the normal authenticated `Upgrade` API:

```bash
uv run poc/1-unsigned-firmware/root.py <stock.pak> <camera-ip> <admin-password>
sleep 60
nc <camera-ip> 23   # uid=0(root)
```

The camera stays fully functional. Needs `mksquashfs`, `unsquashfs`, and
`ubinize` (mtd-utils).

## 2. Shared TLS key (CWE-321)

Every Reolink firmware image checked ships the same HTTPS private key and
self-signed certificate (`self.key` md5 `0206283fd94ad3e524faa22252522433`).
The identical pair is in 75 product/hardware/firmware combos across 67
products, builds June 2023 through October 2026. HTTPS is off by default; once
enabled, nginx serves this key, so anyone with the public firmware can
impersonate the camera and decrypt RSA-key-exchange sessions.

```bash
uv run poc/2-hardcoded-tls-key/keycheck.py <firmware.zip|firmware.pak|dir>
```

Same class as CVE-2022-21199 (a 2016 key). That fix moved the key out of the
webroot but kept it hardcoded, and the replacement is shared fleet-wide too.

## Vendor response

On the unsigned firmware:

> This is a known matter within our team, and we plan to further improve the
> firmware signature verification mechanism in future updates.
>
> Regarding the severity assessment, we do not agree with the rating proposed
> in your report. An attacker would first need to obtain administrator
> privileges, and firmware packages cannot be uploaded remotely. Based on our
> internal assessment, we classify this matter as a low-severity security
> issue.

On the shared TLS key:

> The HTTPS functionality on Reolink devices is disabled by default.
>
> When users choose to enable HTTPS, the system explicitly warns them of the
> potential security risks and recommends that they upload and use their own
> private certificates.

## Layout

```
poc/1-unsigned-firmware/
  root.py        one command: extract, inject, repack, upload
  pak.py         pak list / extract / build (swap app, fix CRC)
  pwn_upload.py  login + UpgradePrepare + chunked Upgrade
  ttd.c, ttd     1 KB static ARM telnetd
poc/2-hardcoded-tls-key/
  keycheck.py    print the TLS key md5 from a local firmware image
```

Requires Python 3 with `requests`. Finding 1 also needs `mksquashfs`,
`unsquashfs`, and `ubinize` (mtd-utils); finding 2 needs `unsquashfs` and
`unzip`.
