# webconnect-bridge

Keeping Brother Web Connect alive for older printers that don't support TLS 1.2

[![publish](https://github.com/mihai-max/webconnect-bridge/actions/workflows/publish.yml/badge.svg)](https://github.com/mihai-max/webconnect-bridge/actions/workflows/publish.yml)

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
  ghcr.io/mihai-max/webconnect-bridge:latest
```

Or with compose (also builds locally if you prefer):

```sh
docker compose up -d
```

UI: **http://&lt;host&gt;:8088** — set the printer IP and see which part of the connection works.
A new IP is used as soon as you save it, without a restart.

Then on the printer: **Network → Protocol → Proxy** → point it at `<host>:8080`
(the UI shows the exact string) and press **Web Connect** once.

## Settings

| variable | default | meaning |
|---|---|---|
| `PRINTER_IP` | empty | printer address; an address saved in the UI takes precedence |
| `UI_PASSWORD` | empty | password for the web UI; empty means no login |
| `UI_PORT` | `8088` | web UI port |
| `PROXY_PORT` | `8080` | port the printer uses as its proxy |
| `PROXY_ALLOW` | `brother.com,brother.co.jp,*` | domains the proxy connects to, subdomains included; `*` is any internet host |
| `SERVE_CERTSET` | `1` | serve the printer a certificate set that already contains the bridge CA, so it installs it itself and it survives a power-off; `0` falls back to patching memory only |
| `CERTSET_VER` | empty | version to serve; empty means Brother's current version + 1 |
| `BLOCK_CERTSET` | `auto` | only used when `SERVE_CERTSET` is off: `auto` lets one download through after the printer needs it, `1` never, `0` always |
| `UI_HOSTS` | empty | extra host names the UI may be opened under when no password is set |
| `TELNET_PASSWORD` | `access` | the printer's telnet password |

## Scan to Paperless-ngx

Enter the address and API token of your Paperless-ngx under *Scan to Paperless-ngx* in the web UI.
The bridge then adds a **Paperless** button to the Web Connect menu on the printer. Scans sent with
it go from the bridge straight to Paperless as PDF. Brother's server still provides the rest of the
menu, so the printer needs its internet connection.

On the printer:

1. Choose one document, or one document per page.
2. After each scan, from the feeder too, choose what comes next: **Finish and send**, **Scan more
   pages**, **Scan the back sides** or **Discard the scan**.
3. For double-sided originals, scan the fronts, choose *Scan the back sides*, turn the whole stack over
   and scan it again. The bridge puts the pages in order. If the number of pages differs, the back sides
   are not added and the printer says so.

If nobody answers for five minutes, the scan is sent as it is. Until then it is only kept in memory, so
restarting the bridge loses it.

Pages that are sideways or upside down are turned upright, without re-encoding them. The bridge reads the
text in each direction to tell. Pages without enough readable text stay as they are.

- **Several people:** save one API token per person. The printer then asks who a scan is for, and that person
  becomes the owner in Paperless. Changing the Paperless address removes everyone, because saved tokens are
  never sent to a new address.
- The tokens are stored in `/data/config.json`, readable by its owner only. The web UI never shows them.
- The printer has no login, so any device that can use the proxy can also send documents to Paperless.
- Paperless answers error 400 to addresses it was not set up for. The bridge then asks again as
  `localhost`, which a direct connection accepts. If a reverse proxy is in between, use the address
  from Paperless's own `PAPERLESS_URL`, or add yours to its `PAPERLESS_ALLOWED_HOSTS`.
- `PAPERLESS_URL` and `PAPERLESS_TOKEN` set the address and one person from the environment.

### Sort piles with AI (optional)

Off by default. Open *Sort piles with AI* in the web UI and enter a service, a model and an API key. The
printer then also offers **Sort into documents**: scan a mixed pile, and an AI model finds the pages that
belong to the same document. Each document arrives in Paperless as its own PDF with a suggested title.

- **Services:** Claude, or OpenAI and compatible services such as a local Ollama.
- **What is sent:** the recognised text of the pages in that pile, not the images. Text recognition runs on
  the bridge and knows German and English. With a local model, nothing leaves your network.
- **Claude Opus 5.6**, the default for Claude, requires 30-day data retention by Anthropic. If it declines a
  request by mistake, Anthropic answers it with another Claude model.
- **Check the result.** The bridge makes sure that every page ends up in exactly one document, but the model
  can still group pages wrongly. The activity log lists which pages went together.
- If anything goes wrong, the whole pile is sent as one document.

The settings can also come from `AI_PROVIDER` (`anthropic` or `openai`), `AI_KEY`, `AI_MODEL` and `AI_URL`.

## Traffic recording

The switch under *Traffic recording* keeps a decrypted copy of what the printer and the servers
send each other, to work out how Web Connect talks. It is off by default, stops after 15 minutes
or 64 MB, and lives in memory only, so a restart deletes it.

- `/recording.txt` is the readable version. Logins and email addresses are hidden where they are
  recognised, which is not a guarantee. Read it before you share it.
- `/recording.zip` holds the untouched bytes, including account logins and scans. Don't share it.

Set `UI_PASSWORD` if others can reach the web UI, because anyone who can open it can record.

## Security

- Set `UI_PASSWORD` if other people use your network. Without it, anyone who can reach port 8088 can change the printer address.
- The UI speaks plain HTTP, so the password crosses your network unencrypted. Put an HTTPS reverse proxy in front if that matters, and don't expose either port to the internet.
- After five wrong passwords, an address has to wait 30 seconds. Sessions last seven days and end when the container restarts.
- Without a password, the UI only answers to IP addresses and local names such as `nas` or `nas.local`. Add other names to `UI_HOSTS`.
- The proxy has no login, because the printer needs to reach it. It connects to any internet host on ports 80 and 443, because the printer also loads icons from hosts outside Brother's domains. It refuses addresses on your own network unless you name them in `PROXY_ALLOW`. Anyone on your network can browse through it, so remove `*` from `PROXY_ALLOW` to restrict it. Anything it blocks appears under Activity.
- Don't install the bridge's CA on computers or phones. Only the printer needs it.

## What it does

| part | detail |
|---|---|
| CA + leaf | generated on first start into `/data`; SANs: `moi.bwc.brother.com`, `connections.brother.com`, `ppv.bwc.brother.com`, `mail.bwc.brother.com`. Certificates for other servers, such as scan destinations, are made on demand |
| proxy `:8080` | accepts TLS 1.0 + legacy ciphers, re-connects upstream with modern TLS; forwards plain HTTP (the `/certset/` fetch) too |
| patcher | telnet `23`, `SET USER 640184.571119` **twice**, finds the decrypted cert set in SDRAM, swaps one root slot for our CA (**same length**), reads back and verifies |
| watcher | re-applies every `watch_seconds` (default 120, set in the UI) — the printer reloads the store from flash at boot |
| web UI `:8088` | connection status, printer settings, event log, telnet log (`/telnet.log`), manual check, optional password |

## How it works

1. Container starts, generates `WebConnect Bridge Root CA` + a leaf for `moi.bwc.brother.com`, starts the proxy.
2. The watcher patches the printer: the decrypted `/certset/certfile` bundle lives as one PEM string in SDRAM and is what the TLS client actually validates against. One root slot is replaced with our CA, keeping the string length identical so nothing shifts.
3. The printer asks for `/certset/ver` and `/certset/certfile`. By default the bridge answers with
   its own set: Brother's roots with the bridge CA in place of the Starfield Services root, the
   version bumped so the printer downloads and stores it. The bridge CA is then a trusted root on
   the printer and stays trusted after a reboot. The memory patch over telnet remains as a backup.
4. TLS handshake: bridge presents `CN=moi.bwc.brother.com`, chain to a CA now present in the cached set → accepted → HTTP flows to Brother.

If the printer later shows `06` again (it rebooted and reloaded the genuine store),
the watcher fixes it within two minutes — or press **Check printer now**.

## Printer quirks encoded here

- The debug unlock code must be sent **twice** (`SET USER 640184.571119`), otherwise the console stays in normal mode.
- `Modify` needs **byte** writes when the address isn't 4-byte aligned; word writes land elsewhere.
- `STORE_LO` and `STORE_HI` set the memory range that is scanned for the certificate store (default
  `0x4A600000`–`0x4A700000`). Widen it if the store sits elsewhere on your model.
- The usual slot is `GlobalSign Root CA`. If the store does not have it, the bridge replaces another root, starting with the one that expired first. The activity log names it.
- The cert-store address **moves between boots**, so it is found by scanning `0x4a600000–0x4a700000`, not hard-coded.

## Build locally

```sh
docker build -t webconnect-bridge .
```

## Tests

```sh
pip install "cryptography>=50,<51" "pypdf>=7,<8" "pillow>=13,<14" "anthropic>=2.25,<3"
python -m unittest discover tests
```

They run against a simulated printer. The tests for upright pages need `tesseract` and are skipped without it.

## Publishing

`.github/workflows/publish.yml` builds `linux/amd64` + `linux/arm64` and pushes to
`ghcr.io/<owner>/webconnect-bridge` on every push to `main`, on `v*` tags, and on
manual dispatch. Pull requests build without pushing. Images are tagged `latest`,
branch, semver, and short SHA.

Check the package's visibility after the first push under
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

© 2026 [Mihai Laudat](https://github.com/mihai-max). Licensed under the
[PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0); see `LICENSE`.

- You may use, change and share the code for noncommercial purposes.
- Business use costs €10 per month for each business, with unlimited printers. See [`COMMERCIAL.md`](COMMERCIAL.md).
- If you use any part of it in other code, include the license or its URL, and this line:

  > Required Notice: Copyright (c) 2026 Mihai Laudat (https://github.com/mihai-max)

The UI font, Archivo, is under the SIL Open Font License (`web/archivo-LICENSE.txt`).
