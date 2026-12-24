# webconnect-bridge

Keeping Brother Web Connect alive for older printers that don't support TLS 1.2

[![publish](https://github.com/YOUR_GITHUB_USER/webconnect-bridge/actions/workflows/publish.yml/badge.svg)](https://github.com/YOUR_GITHUB_USER/webconnect-bridge/actions/workflows/publish.yml)

Keeps **Brother Web Connect** working on old laser MFPs that can only speak TLS 1.0
(BH-class platform: DCP-9015/9017/9020/9022, HL-3180CDW, MFC-9130/9140/9330/9340).

Brother's cloud endpoints now require TLS 1.2+, while the printer offers six 2013-era
ciphers and no SNI — so its connection dies in ~300 ms and the panel shows `03`.
This container bridges that: it terminates the printer's TLS 1.0, re-connects with
modern TLS, and patches the printer's cached certificate set over telnet so the
bridge's certificate is accepted.

It generates its own CA. Nothing from Brother is bundled.

## Quick start (published image)

```sh
docker run -d --name webconnect-bridge --network host \
  -e PRINTER_IP=192.168.0.8 \
  -v "$PWD/data:/data" \
  ghcr.io/YOUR_GITHUB_USER/webconnect-bridge:latest
```

Or with compose (also builds locally if you prefer):

```sh
docker compose up -d
```

UI: **http://&lt;host&gt;:8088** — set the printer IP, check state, download the CA.

Then on the printer: **Network → Protocol → Proxy** → point it at `<host>:8080`
(the UI shows the exact string) and press **Web Connect** once.

## What it does

| part | detail |
|---|---|
| CA + leaf | generated on first start into `/data`; SANs: `moi.bwc.brother.com`, `connections.brother.com`, `ppv.bwc.brother.com`, `mail.bwc.brother.com` |
| proxy `:8080` | accepts TLS 1.0 + legacy ciphers, re-connects upstream with modern TLS; forwards plain HTTP (the `/certset/` fetch) too |
| patcher | telnet `23`, `SET USER 640184.571119` **twice**, finds the decrypted cert set in SDRAM, swaps one root slot for our CA (**same length**), reads back and verifies |
| watcher | re-applies every `watch_seconds` (default 120) — the printer reloads the store from flash at boot |
| web UI `:8088` | state, traffic counters, event log, CA download, manual re-patch |

## How it works

1. Container starts, generates `WebConnect Bridge Root CA` + a leaf for `moi.bwc.brother.com`, starts the proxy.
2. The watcher patches the printer: the decrypted `/certset/certfile` bundle lives as one PEM string in SDRAM and is what the TLS client actually validates against. One root slot is replaced with our CA, keeping the string length identical so nothing shifts.
3. Printer fetches `/certset/ver` and `/certset/certfile` through the proxy, decrypts, caches.
4. TLS handshake: bridge presents `CN=moi.bwc.brother.com`, chain to a CA now present in the cached set → accepted → HTTP flows to Brother.

If the printer later shows `06` again (it rebooted and reloaded the genuine store),
the watcher fixes it within two minutes — or press **patch printer now**.

## Printer quirks encoded here

- The debug unlock code must be sent **twice** (`SET USER 640184.571119`), otherwise the console stays in normal mode.
- `Modify` needs **byte** writes when the address isn't 4-byte aligned; word writes land elsewhere.
- The cert-store address **moves between boots**, so it is found by scanning `0x4a600000–0x4a700000`, not hard-coded.

## Build locally

```sh
docker build -t webconnect-bridge .
```

## Publishing

`.github/workflows/publish.yml` builds `linux/amd64` + `linux/arm64` and pushes to
`ghcr.io/<owner>/webconnect-bridge` on every push to `main`, on `v*` tags, and on
manual dispatch. Pull requests build without pushing. Images are tagged `latest`,
branch, semver, and short SHA.

First push creates a **private** package — make it public under
*repository → Packages → package settings → Change visibility*.

## Notes and limits

- **RAM only.** The patch touches the decrypted cache in SDRAM, not flash, so a bad write is recoverable by power cycle. Making it survive a reboot without the watcher needs either a flash-capable console (reads/writes at `0xe0000000` fault in the console's task) or the cert-set AES key, which is not a constant in the firmware image.
- No firmware is redistributed; only this code and the CA it generates.
- `./data` holds private keys — don't commit it.

## Legal (Germany)

Reverse engineering for interoperability is permitted (§69d/§69e UrhG); no copy-protection
is circumvented (updates are CRC-checked, not DRM). Extracted facts such as fingerprints are
not copyrightable. "Brother" is used nominatively. You are patching a device you own, over
interfaces it exposes.

## License

MIT — see `LICENSE`.
