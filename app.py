#!/usr/bin/env python3
"""
webconnect-bridge - make an old Brother MFP's Web Connect work again.

What it does
------------
1. Generates its own root CA + a leaf for moi.bwc.brother.com (first run).
2. Runs a proxy that terminates the printer's TLS 1.0 and re-connects upstream
   with modern TLS.  Plain HTTP (the /certset/ fetch) is forwarded too.
3. Patches the printer's *cached, decrypted* cert set over the telnet debug
   console so the leaf validates: one root slot is replaced by our CA,
   same length so nothing shifts.  The store is reloaded from flash at boot,
   so a watcher re-applies it.
4. Serves a small web UI with status, settings and a manual check.  Set
   UI_PASSWORD to require a login.

No crypto is done "by hand": TLS is Python's ssl, the CA/leaf is `cryptography`.
"""
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import select
import socket
import ssl
import tempfile
import threading
import time
import warnings
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import paperless
import sorter
from recording import Recorder

# Old TLS and the odd serial numbers of 1990s root certificates are the point here.
warnings.filterwarnings("ignore", message="ssl.TLSVersion.TLSv1 is deprecated")
warnings.filterwarnings("ignore", message="Parsed a serial number")

DATA = os.environ.get("DATA_DIR", "/data")
os.makedirs(DATA, exist_ok=True)

DEFAULTS = {
    "printer_ip": os.environ.get("PRINTER_IP", ""),
    "proxy_port": int(os.environ.get("PROXY_PORT", "8080")),
    "ui_port": int(os.environ.get("UI_PORT", "8088")),
    "telnet_password": os.environ.get("TELNET_PASSWORD", "access"),
    "debug_code": "640184.571119",
    "store_lo": int(os.environ.get("STORE_LO", "0x4A600000"), 0),
    "store_hi": int(os.environ.get("STORE_HI", "0x4A700000"), 0),
    "slot_name": "GlobalSign Root CA",
    "watch_seconds": 120,
    "paperless_url": os.environ.get("PAPERLESS_URL", ""),
    "paperless_token": os.environ.get("PAPERLESS_TOKEN", ""),
    "paperless_people": [],
    "ai_provider": os.environ.get("AI_PROVIDER", ""),
    "ai_key": os.environ.get("AI_KEY", ""),
    "ai_model": os.environ.get("AI_MODEL", ""),
    "ai_url": os.environ.get("AI_URL", ""),
    "sans": ["moi.bwc.brother.com", "connections.brother.com",
             "ppv.bwc.brother.com", "mail.bwc.brother.com"],
}
MIN_WATCH, MAX_WATCH = 30, 86400
CFG_PATH = os.path.join(DATA, "config.json")


CFG_LOCK = threading.Lock()


def _csv(name, default):
    return [h.strip().lower() for h in os.environ.get(name, default).split(",") if h.strip()]


UI_PASSWORD = os.environ.get("UI_PASSWORD", "")
# Extra names the UI may be opened under when no password is set (see host_ok).
UI_HOSTS = _csv("UI_HOSTS", "")
# Brother's certificate set overwrites the bridge's certificate: "auto" lets the printer
# download it once whenever it needs it, "1" never and "0" always.
BLOCK_CERTSET = os.environ.get("BLOCK_CERTSET", "auto").strip().lower()
# Serve the printer a certificate set that already contains the bridge CA, so it installs
# it itself and it survives a power-off.  "0"/"off" falls back to patching RAM only.
SERVE_CERTSET = os.environ.get("SERVE_CERTSET", "1").strip().lower() not in ("0", "false", "no", "off")
CERTSET_VER = os.environ.get("CERTSET_VER", "").strip()        # "" means Brother's version + 1
CERTSET_HOST = "cu.bwc.brother.com"
# Domains the proxy will connect to, subdomains included.  "*" is any internet host.
PROXY_ALLOW = _csv("PROXY_ALLOW", "brother.com,brother.co.jp,*")


def _saved():
    try:
        with open(CFG_PATH) as f:
            c = json.load(f)
        return c if isinstance(c, dict) else {}
    except (OSError, ValueError):
        return {}


def cfg():
    """Current settings: defaults and environment, then whatever the UI saved."""
    return {**DEFAULTS, **_saved()}


def write_private(path, data):
    """Atomically write a file only the owner can read."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)
    os.replace(tmp, path)


def save_cfg(patch):
    # Only UI-edited keys are stored, so environment changes still apply later.
    with CFG_LOCK:
        write_private(CFG_PATH, json.dumps({**_saved(), **patch}, indent=2).encode())


# ----------------------------------------------------------------- stats -----
STATS = {"started": time.time(), "conns": 0, "tls": 0, "blocked": 0,
         "bytes_up": 0, "bytes_down": 0, "errors": 0}
# state: unset | checking | patched | failed
PRINTER = {"ip": "", "state": "unset", "message": "", "checked_at": None}
# Last attempt to reach Brother: ok is None until there has been one.
LINK = {"ok": None, "at": None, "host": "", "printer_tls": "", "upstream_tls": "", "error": ""}
EVENTS = []
# How far the current check is. Reading and writing take about as long as each other.
PROGRESS = {"percent": 0, "step": ""}
WAKE = threading.Event()        # set to make the watcher check the printer now


def progress(percent, step):
    PROGRESS.update(percent=int(percent), step=step)


def clean(text, limit=300):
    """Printer and proxy clients control parts of the log: keep it one plain line."""
    text = "".join(ch if ch.isprintable() else "?" for ch in str(text))
    return text if len(text) <= limit else text[:limit] + "..."


def note(msg, level="info"):
    msg = clean(msg)
    EVENTS.append({"at": time.time(), "level": level, "text": msg})
    del EVENTS[:-120]
    print("%s  %s" % (datetime.now().strftime("%H:%M:%S"), msg), flush=True)


# ---------------------------------------------------------------- certs -----
def ensure_certs(c):
    ca_key_p = os.path.join(DATA, "ca.key")
    ca_pem_p = os.path.join(DATA, "ca.pem")
    leaf_p = os.path.join(DATA, "leaf.pem")          # leaf + CA chain
    leaf_key_p = os.path.join(DATA, "leaf.key")
    if all(os.path.exists(p) for p in (ca_key_p, ca_pem_p, leaf_p, leaf_key_p)):
        for p in (ca_key_p, leaf_key_p):        # earlier versions left these readable
            try:
                os.chmod(p, 0o600)
            except OSError as e:
                note("could not restrict %s: %s" % (p, e.strerror), "error")
        return ca_pem_p, leaf_p, leaf_key_p

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "WebConnect Bridge"),
                         x509.NameAttribute(NameOID.COMMON_NAME, "WebConnect Bridge Root CA")])
    ca = (x509.CertificateBuilder()
          .subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(days=1))
          .not_valid_after(now + timedelta(days=7300))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True,
                                       False, False), critical=True)
          .sign(ca_key, hashes.SHA256()))

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "moi.bwc.brother.com")]))
            .issuer_name(ca.subject)
            .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=7300))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName(n) for n in c["sans"]]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))

    pem = serialization.Encoding.PEM
    write_private(ca_key_p, ca_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
    write_private(ca_pem_p, ca.public_bytes(pem))
    write_private(leaf_key_p, leaf_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
    # chain: leaf first, then CA (some stacks need the issuer in the handshake)
    write_private(leaf_p, leaf.public_bytes(pem) + ca.public_bytes(pem))
    note("generated CA + leaf for moi.bwc.brother.com")
    return ca_pem_p, leaf_p, leaf_key_p


# ---------------------------------------------------------------- proxy -----
HEX = re.compile(rb"^([0-9A-Fa-f]{8}):\s((?:[0-9A-Fa-f]{2} ){1,16})")


MAX_CONNS = 64
IDLE_SECONDS = 300
CONN_SLOTS = threading.BoundedSemaphore(MAX_CONNS)


def read_head(s, limit=8192, seconds=30):
    d = b""
    end = time.monotonic() + seconds
    while b"\r\n\r\n" not in d and len(d) < limit and time.monotonic() < end:
        try:
            b = s.recv(1024)
        except OSError:
            break
        if not b:
            break
        d += b
    return d


class Gate:
    """Decides when the printer may download Brother's certificate set.

    A printer that was switched off falls back to an old set and needs the current one, or
    it shows error 03.  Once it has that and the bridge's certificate is back in place, more
    downloads would only remove it again, so they are blocked until the printer turns up
    without the certificate, refuses it, or Brother publishes another version."""

    SETTLE = 8                  # seconds the printer gets to unpack a downloaded set
    HOLD = 75                   # longest time a connection is held until the certificate is back

    def __init__(self):
        self.lock = threading.Lock()
        self.may = True
        self.since = 0.0
        self.restoring = False      # the certificate is missing because of a download
        self.version = self.loaded = None

    def allows(self):
        if BLOCK_CERTSET in ("0", "false", "no", "off"):
            return True
        if BLOCK_CERTSET in ("1", "true", "yes", "on"):
            return False
        with self.lock:
            return self.may or self.version != self.loaded

    def saw_version(self, version):
        with self.lock:
            self.version = version

    def downloaded(self):
        with self.lock:
            self.may, self.restoring, self.loaded = False, True, self.version
            self.since = time.monotonic()

    def checked(self, was_missing):
        """After a finished check: whether the certificate had to be written."""
        with self.lock:
            if not self.restoring:
                self.may = self.may or was_missing
            elif not was_missing and time.monotonic() - self.since >= self.SETTLE:
                # only a check that finds every copy in order ends it: the printer may
                # still have been unpacking the new set during the one before
                self.restoring = False

    def hold(self):
        """Wait until the certificate is back after a download; connecting earlier must fail."""
        end = time.monotonic() + self.HOLD
        while self.restoring and PRINTER["state"] != "failed" and time.monotonic() < end:
            time.sleep(0.1)

    def refused(self):
        with self.lock:
            self.may = self.may or not self.restoring


GATE = Gate()


def http_body(data, streaming=False):
    """Body of a complete, successful answer, else None; streaming if more may follow."""
    head, end, body = data.partition(b"\r\n\r\n")
    length = re.search(rb"(?im)^content-length:\s*(\d{1,9})\s*$", head)
    if not end or not re.match(rb"HTTP/1\.[01] 200\b", head) or length and len(body) < int(length[1]):
        return None
    if streaming and not length:
        return None
    return body


# --------------------------------------------------------- served certset -----
CERTSET = {"version": None, "json": None, "built": 0.0, "error": ""}
CERTSET_LOCK = threading.Lock()
ANCHOR = "Starfield Services Root"              # the root moi.bwc.brother.com chains to
CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?", re.S)


def build_certset():
    """Brother's root bundle with the bridge CA in place of the Starfield Services root,
    the version bumped, Brother's signature kept.  The printer stores this, so the bridge
    CA is trusted after a reboot without any RAM patch.  Needs the bridge's own internet."""
    import urllib.request
    base = "http://%s/certset/" % CERTSET_HOST
    ver = urllib.request.urlopen(base + "ver", timeout=10).read().decode("latin-1").strip()
    # v2 is the plaintext form: {"version", "data": base64 PEM bundle, "signature"}
    j = json.loads(urllib.request.urlopen(base + "v2/certfile", timeout=25).read())
    data = base64.b64decode(j["data"])
    with open(os.path.join(DATA, "ca.pem"), "rb") as f:
        ours = f.read().strip() + b"\n"
    old = None
    for cert in CERT_RE.findall(data):
        try:
            if ANCHOR in x509.load_pem_x509_certificate(cert).subject.rfc4514_string():
                old = cert
                break
        except Exception:
            continue
    if old is None:
        raise RuntimeError("anchor certificate not found in Brother's bundle")
    newdata = data.replace(old, ours if len(ours) >= len(old) else ours + b"\n" * (len(old) - len(ours)))
    version = CERTSET_VER or str(int(ver) + 1)
    out = {"version": version, "data": base64.b64encode(newdata).decode(), "signature": j["signature"]}
    CERTSET.update(version=version, json=json.dumps(out, indent=2).encode(), built=time.time(), error="")
    note("built our certificate set v%s from Brother's v%s (%d roots)"
         % (version, ver, len(CERT_RE.findall(newdata))))


def certset_get():
    """The built set, or None if it could not be built (then the request is passed through)."""
    with CERTSET_LOCK:
        if CERTSET["json"] is None:
            try:
                build_certset()
            except Exception as e:
                CERTSET["error"] = clean(repr(e), 160)
                note("could not build our certificate set, passing the printer's request through: %s"
                     % CERTSET["error"], "error")
                return None
        return CERTSET


def serve_certset(conn, path, count):
    """Answer /certset/ver and /certset/certfile with our own set. Returns True if handled."""
    cs = certset_get()
    if not cs:
        return False
    if path.endswith("/certset/ver"):
        body, ctype = cs["version"].encode(), b"text/plain"
    elif "/certset/" in path and "certfile" in path:
        body, ctype = cs["json"], b"application/json"
        GATE.downloaded()                       # also restore the RAM patch as a safety net
        if cfg()["printer_ip"] and PRINTER["state"] == "patched":
            PRINTER["state"] = "checking"
        WAKE.set()
    else:
        return False
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n"
                 b"Connection: close\r\n\r\n%s" % (ctype, len(body), body))
    count(body)
    note("served our certificate set: %s (%d B)" % (path, len(body)))
    return True


def is_certset_download(path):
    path = unquote(path).lower()
    return "/certset/" in path and not path.endswith("/certset/ver")


class Blocked(Exception):
    pass


def resolve(host, port, default_port):
    """Addresses to try for a requested host; raises Blocked if it is not allowed.

    Hosts named in PROXY_ALLOW are trusted.  "*" adds every host on the internet, but not
    this machine or the local network, which the proxy would otherwise open to anyone.
    """
    host = (host or "").lower().rstrip(".")
    if not host or port != default_port:
        raise Blocked("only web addresses on the standard port are supported")
    if any(host == a or host.endswith("." + a) for a in PROXY_ALLOW if a != "*"):
        return [host]
    if "*" not in PROXY_ALLOW:
        raise Blocked("not in PROXY_ALLOW")
    public = []
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_global and not ip.is_multicast:
            public.append(str(ip))
    if not public:
        raise Blocked("an address on the local network")
    return public


def connect(addresses, port):
    for i, a in enumerate(addresses):
        try:
            return socket.create_connection((a, port), 10)
        except OSError:
            if i == len(addresses) - 1:
                raise


RECORDER = Recorder()


NAMELESS = "0" * 12


def named(url, person):
    """Someone from an earlier version, who was saved without a name, as Paperless knows them."""
    if person.id != NAMELESS:
        return person
    try:
        return paperless.identify(url, person.token)
    except paperless.PaperlessError:
        return paperless.identify(url, person.token, person.name)


def paperless_settings():
    """Address of Paperless and the people who receive scans."""
    c = cfg()
    people = [paperless.Person(p["id"], p["name"], p["token"]) for p in c["paperless_people"]]
    if not people and c["paperless_token"]:             # from the environment or an earlier version
        people = [paperless.Person(NAMELESS, "Default", c["paperless_token"])]
    return c["paperless_url"], people


def save_people(url, people):
    save_cfg({"paperless_url": url, "paperless_token": "", "paperless_people": [p._asdict() for p in people]})


def ai_settings():
    c = cfg()
    provider = c["ai_provider"] if c["ai_provider"] in (sorter.CLAUDE, sorter.COMPATIBLE) else ""
    return sorter.Settings(provider, c["ai_key"],
                           c["ai_model"] or (sorter.CLAUDE_MODEL if provider == sorter.CLAUDE else ""),
                           "" if provider == sorter.CLAUDE else c["ai_url"] or sorter.OPENAI_URL)


PAPERLESS = paperless.Menu(paperless_settings, note, ai_settings)


class Tally:
    """Counts one connection's traffic, for the statistics and the recording."""

    def __init__(self, record):
        self.record = record
        self.total = {"bytes_up": 0, "bytes_down": 0, "answer": ""}
        self.keep = False           # collect the answer, for the small certificate set files
        self.got = b""
        self.complete = None        # called once with the whole body

    def add(self, key, d):
        STATS[key] += len(d)
        self.total[key] += len(d)
        RECORDER.add(self.record, key, d)
        if self.keep and key == "bytes_down" and len(self.got) < 4 << 20:
            self.got += d
            self.finish(streaming=True)
        if key == "bytes_down" and not self.total["answer"]:
            m = re.match(rb"HTTP/1\.[01] (\d{3})", d)
            self.total["answer"] = "HTTP " + m.group(1).decode() if m else "not HTTP"

    def finish(self, streaming=False):
        """Report the body as soon as it is there: the connection may stay open long after."""
        if self.complete:
            body = http_body(self.got, streaming)
            if body is not None:
                complete, self.complete = self.complete, None
                complete(body)

    def up(self, d):
        self.add("bytes_up", d)

    def down(self, d):
        self.add("bytes_down", d)


def relay(client, up, tally, first=b""):
    """Copy both ways until either side is done; first is what was already read from the client.

    One thread does it all, because an ssl connection must not be read and written by two
    threads at once."""
    buf = {client: bytearray(), up: bytearray(first)}       # waiting to be sent to that side
    total = tally.total
    if first:
        tally.up(first)
    ended = set()                                           # sides that sent everything
    active = time.monotonic()
    for s in buf:
        s.settimeout(0)
    while True:
        busy, blocked = False, set()
        for src, dst, key in ((client, up, "bytes_up"), (up, client, "bytes_down")):
            if src not in ended and len(buf[dst]) < 1 << 18:
                try:
                    d = src.recv(16384)
                except (ssl.SSLWantReadError, BlockingIOError):
                    pass
                except ssl.SSLWantWriteError:
                    blocked.add(src)
                except (OSError, ValueError):
                    ended.add(src)
                else:
                    if d:
                        busy = True
                        buf[dst] += d
                        tally.add(key, d)
                    else:
                        ended.add(src)
            if buf[dst]:
                try:
                    n = dst.send(buf[dst][:16384])
                    del buf[dst][:n]
                    busy = True
                except (ssl.SSLWantWriteError, BlockingIOError):
                    blocked.add(dst)
                except ssl.SSLWantReadError:
                    pass
                except (OSError, ValueError):
                    return
        if busy:
            active = time.monotonic()
            continue
        if up in ended and not buf[client]:
            break
        # a client that left may still have a request on its way to be answered
        limit = IDLE_SECONDS if client not in ended else 30 if total["bytes_up"] else 0
        wait = active + limit - time.monotonic()
        if wait <= 0:
            break
        reading = [s for s, other in ((client, up), (up, client))
                   if s not in ended and len(buf[other]) < 1 << 18]
        select.select(reading, list(blocked), [], wait)
    for s in buf:
        if isinstance(s, ssl.SSLSocket):
            try:
                s.unwrap()                                  # say goodbye, without waiting for a reply
            except (OSError, ValueError):
                pass


class Busy:
    """Whether the printer is using Web Connect. Its memory is left alone during that time."""
    QUIET = 20                  # seconds without a connection before it counts as idle
    PATIENCE = 900              # a connection left open does not stop the checks for ever

    def __init__(self):
        self.lock = threading.Lock()
        self.open = 0
        self.last = -self.QUIET - 1.0

    def __enter__(self):
        with self.lock:
            self.open += 1

    def __exit__(self, *exc):
        with self.lock:
            self.open -= 1
            self.last = time.monotonic()

    def __bool__(self):
        return self.open > 0 or time.monotonic() - self.last < self.QUIET

    def wait(self):
        end = time.monotonic() + self.PATIENCE
        while self and time.monotonic() < end:
            time.sleep(0.5)
        return not self


PRINTER_BUSY = Busy()


def seen_version(body):
    if 0 < len(body) < 100:
        GATE.saw_version(body.strip())


def downloaded(body):
    if body:
        GATE.downloaded()
        note("the printer loaded a new certificate set, so the bridge certificate is put back now")
        if cfg()["printer_ip"]:
            PRINTER["state"] = "checking"
            progress(0, "Putting the certificate back")
            WAKE.set()


class NoUpstream(Exception):
    """The server the printer asked for cannot be reached; already logged."""


def handle(conn, ctx):
    socks = [conn]
    busy = contextlib.ExitStack()
    try:
        conn.settimeout(30)
        head = read_head(conn)
        parts = head.split(b"\r\n")[0].decode("latin-1").split()
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        if target.startswith("/"):
            note("a browser opened the proxy port; the web UI is on port %d" % DEFAULTS["ui_port"])
            text = b"This port is for the printer. The web UI is on port %d.\n" % DEFAULTS["ui_port"]
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                         b"Connection: close\r\n\r\n%s" % (len(text), text))
            return
        tunnel = method == "CONNECT"
        try:
            url = urlsplit("//" + target if tunnel else target)
            host, port = url.hostname, url.port or (443 if tunnel else 80)
        except ValueError:
            host, port = None, 0
        if not tunnel and host == CERTSET_HOST and "/certset/" in url.path and SERVE_CERTSET:
            tally = Tally(RECORDER.open(target))
            tally.up(head)
            if serve_certset(conn, url.path, tally.down):
                return
        if not tunnel and host and is_certset_download(url.path) and not GATE.allows():
            note("kept the printer's certificates: blocked %s" % target)
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        if not tunnel and host == paperless.MENU_HOST and url.path == paperless.ICON_PATH:
            with open(os.path.join(WEB, "paperless.jpg"), "rb") as f:
                paperless.reply(conn, lambda d: None, f.read(), b"image/jpeg")
            return
        try:
            addresses = resolve(host, port, 443 if tunnel else 80)
        except Blocked as e:
            STATS["blocked"] += 1
            note("blocked %s %s (%s)" % (method, target, e), "error")
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        if not tunnel:
            up = connect(addresses, 80)
            socks.append(up)
            up.sendall(head)
            note("HTTP %s" % target)
            tally = Tally(RECORDER.open(target))
            tally.up(head)
            tally.keep = "/certset/" in unquote(url.path).lower()
            if tally.keep:
                tally.complete = downloaded if is_certset_download(url.path) else seen_version
            relay(conn, up, tally)
            tally.finish()
            return
        host_ctx = context_for(host, ctx)
        if GATE.restoring:
            started = time.monotonic()
            GATE.hold()
            note("held the printer's connection for %d s until the certificate was back" % (time.monotonic() - started))
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        try:
            client = host_ctx.wrap_socket(conn, server_side=True)
        except OSError as e:
            STATS["errors"] += 1
            note("the printer refused the secure connection for %s: %s"
                 % (host, getattr(e, "reason", None) or e), "error")
            recheck_soon()
            return
        socks.append(client)
        STATS["tls"] += 1
        seen = {"at": time.time(), "host": host, "printer_tls": client.version() or "",
                "upstream_tls": "", "error": ""}
        tally = Tally(RECORDER.open("https://%s" % host))

        def dial():
            try:
                raw = connect(addresses, 443)
                socks.append(raw)
                up = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
                socks.append(up)
            except OSError as e:
                LINK.update(seen, ok=False, error=clean(e, 160))
                note("could not connect to %s: %s" % (host, e), "error")
                raise NoUpstream from None
            LINK.update(seen, ok=True, at=time.time(), upstream_tls=up.version() or "")
            note("%s from the printer, %s to %s" % (LINK["printer_tls"], LINK["upstream_tls"], host))
            return up

        on = PAPERLESS.enabled()
        busy.enter_context(PRINTER_BUSY)
        try:
            if on and host == paperless.MENU_HOST:
                paperless.serve_menu(client, dial, PAPERLESS, tally.up, tally.down)
            else:
                first = b""
                if on and host == paperless.UPLOAD_HOST:
                    first = paperless.serve_uploads(client, PAPERLESS, tally.up, tally.down, DATA)
                if first or not tally.total["bytes_up"]:
                    relay(client, dial(), tally, first)
        except NoUpstream:
            STATS["errors"] += 1
            return
        done = tally.total
        if not done["bytes_up"]:
            note("the printer left %s without asking for anything; it may not trust the certificate" % host, "error")
            recheck_soon()
        else:
            answer = done["answer"] or "no answer"
            note("%s: %d B sent, %d B received, first answer %s"
                 % (host, done["bytes_up"], done["bytes_down"], answer),
                 "info" if answer.startswith(("HTTP 1", "HTTP 2", "HTTP 3")) else "error")
    except Exception as e:
        STATS["errors"] += 1
        note("connection error: %r" % (e,), "error")
    finally:
        busy.close()
        for s in reversed(socks):
            try:
                socket.socket.shutdown(s, socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


def tls_context(cert_path, key_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # old printer: TLS 1.0 + SHA1 ciphers, but never anonymous or unencrypted ones
    ctx.set_ciphers("ALL:!aNULL:!eNULL:@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.load_cert_chain(cert_path, key_path)
    return ctx


HOST_CONTEXTS = {}
HOST_LOCK = threading.Lock()


def context_for(host, default):
    """TLS settings with a certificate that names this host.

    The printer checks the name, and it sends scans to servers outside Brother's domains."""
    host = host.lower().rstrip(".")
    if host in DEFAULTS["sans"]:
        return default
    with HOST_LOCK:
        if host not in HOST_CONTEXTS:
            if len(HOST_CONTEXTS) >= 200:
                HOST_CONTEXTS.clear()
            HOST_CONTEXTS[host] = make_host_context(host)
        return HOST_CONTEXTS[host]


def make_host_context(host):
    key_path = os.path.join(DATA, "leaf.key")
    with open(os.path.join(DATA, "ca.pem"), "rb") as f:
        ca = x509.load_pem_x509_certificate(f.read())
    with open(os.path.join(DATA, "ca.key"), "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), None)
    with open(key_path, "rb") as f:
        public = serialization.load_pem_private_key(f.read(), None).public_key()
    try:
        name = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        name = x509.DNSName(host)
    cert = (x509.CertificateBuilder()
            # a common name holds 64 characters at most; the full name is in the SAN
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
            .issuer_name(ca.subject).public_key(public).serial_number(x509.random_serial_number())
            .not_valid_before(ca.not_valid_before_utc).not_valid_after(ca.not_valid_after_utc)
            .add_extension(x509.SubjectAlternativeName([name]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    # ssl only loads files, and /data is the one place that is always writable
    with tempfile.NamedTemporaryFile(dir=DATA, suffix=".pem") as f:
        f.write(cert.public_bytes(pem) + ca.public_bytes(pem))
        f.flush()
        return tls_context(f.name, key_path)


def recheck_soon():
    """The printer refused a certificate: it may have reloaded its own store."""
    GATE.refused()
    if PRINTER["state"] == "patched" and time.time() - (PRINTER["checked_at"] or 0) > 30:
        WAKE.set()


def serve_client(conn, ctx):
    try:
        handle(conn, ctx)
    finally:
        CONN_SLOTS.release()


def proxy_loop(c, leaf_p, leaf_key):
    ctx = tls_context(leaf_p, leaf_key)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", c["proxy_port"]))
    srv.listen(32)
    note("proxy listening on :%d" % c["proxy_port"])
    while True:
        conn, _ = srv.accept()
        if not CONN_SLOTS.acquire(blocking=False):
            conn.close()
            continue
        STATS["conns"] += 1
        threading.Thread(target=serve_client, args=(conn, ctx), daemon=True).start()


# -------------------------------------------------------------- printer -----
TELNET_PORT = 23
TELNET_LOG = []


def tlog(mark, text):
    """One line of the telnet log: > sent, < received, * remark."""
    TELNET_LOG.append("%s %s %s" % (datetime.now(timezone.utc).strftime("%H:%M:%S"), mark, clean(text)))
    del TELNET_LOG[:-3000]


class Console:
    MAX_REPLY = 1 << 20

    def __init__(self, ip, password, code):
        # the factory password is public; hiding it would only garble replies
        self.secret = password if password != "access" else ""
        tlog("*", "connecting to %s port %d" % (ip, TELNET_PORT))
        self.s = socket.create_connection((ip, TELNET_PORT), timeout=8)
        self.s.settimeout(0.6)
        self._log_reply(self._read(1.0))
        self._say("", 0.8)
        self._say(password, 1.2)
        for _ in range(2):                      # the code must go twice
            self._say("SET USER %s" % code, 0.8)

    def _say(self, line, wait):
        self._log(">", line or "(Enter)")
        self.s.sendall(line.encode() + b"\r\n")
        self._log_reply(self._read(wait))

    def _log(self, mark, text):
        tlog(mark, text.replace(self.secret, "********") if self.secret else text)

    def _log_reply(self, reply, limit=20):
        lines = [x.strip() for x in re.split(r"[\r\n]+", reply) if x.strip()]
        for x in lines[:limit]:
            self._log("<", x)
        if len(lines) > limit:
            tlog("*", "%d more lines" % (len(lines) - limit))
        if not lines:
            tlog("*", "no reply")

    def _read(self, t=0.8):
        time.sleep(t)
        out = b""
        end = time.monotonic() + 15
        try:
            while len(out) < self.MAX_REPLY and time.monotonic() < end:
                d = self.s.recv(65536)
                if not d:
                    break
                out += d
        except Exception:
            pass
        return out.decode("latin-1", "replace")

    def dump(self, addr, size):
        command = "Dump %X %X" % (addr, size)
        self._log(">", command)
        self.s.sendall(command.encode() + b"\r")
        buf = self._read(0.9)
        out = bytearray()
        first, other = "", []
        for line in buf.split("\n"):
            line = line.strip()
            m = HEX.match(line.encode())
            if m:
                first = first or line
                out += bytes(int(x, 16) for x in m.group(2).split())
            elif line and not line.endswith(command):
                other.append(line)
        # a scan is megabytes of text: log one sample line, the size and anything unexpected
        if first:
            self._log("<", first)
        if other:
            self._log_reply("\n".join(other), 5)
        tlog("*", "%d of %d bytes received%s" % (len(out), size, "" if len(out) == size else ", INCOMPLETE"))
        return bytes(out)

    def put(self, addr, data, done=0.0, share=1.0):
        """Write byte by byte; done and share place this write in the progress of all writes."""
        sent = 0
        tlog(">", "Modify %X ... byte (%d commands, one per byte)" % (addr, len(data)))
        for i in range(len(data)):
            self.s.sendall(("Modify %X %02x byte\r" % (addr + i, data[i])).encode())
            sent += 1
            if sent % 16 == 0:
                progress(60 + 35 * (done + share * sent / len(data)), "Writing the certificate")
                time.sleep(0.08); self._read(0.0)

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


MIN_STORE = 3       # fewer certificates than this is not taken for the printer's store


def find_slots(blob, slot_name, ca):
    """Choose the certificates to replace, one in every copy of the store.

    Old copies stay in memory after the printer loads a new set, and nothing tells which
    one it uses.  So each copy has to hold the bridge's certificate.

    Returns (slots, installed, small, stores): slots as (offset, length, name), whether the
    certificate is already somewhere, whether a copy had nothing long enough, and the copies
    as (certificates, whether ours is among them)."""
    stores, summary, end = [], [], None
    for m in re.finditer(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----(\n*)", blob, re.S):
        if end is None or m.start() - end > 256:        # not right behind the last one: another copy
            stores.append([])
        end = m.end()
        # newlines beyond the usual one are padding from an earlier, shorter patch
        room = len(m.group(0)) - min(1, len(m.group(1)))
        try:
            x = x509.load_pem_x509_certificate(m.group(0))
            cert = (x.subject.rfc4514_string(), x.subject == x.issuer, m.start(), room, x.not_valid_after_utc)
        except Exception:
            cert = ("unreadable", None, m.start(), room, None)
        stores[-1].append(cert)
    slots, installed, small = [], False, False
    for store in stores:
        if ca in blob[store[0][2]:store[-1][2] + store[-1][3]]:
            installed = True
            summary.append((store, True))
            continue
        summary.append((store, False))
        readable = [f for f in store if f[4] is not None]
        # First a bridge certificate from another installation, then the usual slot.
        picks = ([f for f in readable if "WebConnect Bridge" in f[0]]
                 + [f for f in readable if slot_name in f[0]])
        if len(readable) >= MIN_STORE:
            # Otherwise any root will do, since all of the printer's TLS ends at the bridge.
            # The one that expires first is the least likely to be missed.
            picks += sorted((f for f in readable if f[1]), key=lambda f: f[4])
        fit = next((f for f in picks if f[3] >= len(ca)), None)
        if fit:
            slots.append((fit[2], fit[3], fit[0]))
        elif picks:
            small = True
    return slots, installed, small, summary


def short_name(subject):
    m = re.search(r"(?:^|,)(?:CN|OU|O)=((?:\\.|[^,\\])+)", subject)
    return m.group(1) if m else subject


class Superseded(Exception):
    """The printer address changed, or the printer started to work, during a check."""


def read_store(con, c, ip):
    """The memory range that holds the store, and how many bytes could not be read."""
    blob, missing = b"", 0
    a, hi = c["store_lo"], c["store_hi"]

    def read(addr, n):
        if cfg()["printer_ip"] != ip:           # never checked once writing has begun
            raise Superseded
        d = con.dump(addr, n)
        return d if len(d) == n else None

    while a < hi:
        progress(10 + 50 * (a - c["store_lo"]) / (hi - c["store_lo"]), "Reading the printer's memory")
        n = min(0x8000, hi - a)
        d = read(a, n)
        if d is None:                           # reply cut short: ask again in small pieces
            d = b""
            for off in range(0, n, 0x1000):
                size = min(0x1000, n - off)
                part = read(a + off, size)
                if part is None:
                    missing += size
                    part = b"\x00" * size
                d += part
        blob += d
        a += n
    return blob, missing


LAST_SCAN = ""


def report_scan(stores, missing, lo):
    """Log what the memory scan found, but only when it differs from last time."""
    global LAST_SCAN
    lines = []
    for n, (certs, ours) in enumerate(stores, 1):
        names = [short_name(cert[0]) for cert in certs]
        lines.append("certificate store %d of %d at %#x: %d certificates, %s the bridge certificate"
                     % (n, len(stores), lo + certs[0][2], len(certs), "with" if ours else "WITHOUT"))
        lines.append("store %d: %s" % (n, "; ".join(names)))
    if "\n".join(lines) != LAST_SCAN:
        LAST_SCAN = "\n".join(lines)
        if missing:
            lines.append("%d KB of the printer's memory could not be read" % (missing // 1024 or 1))
        for line in lines[:16]:
            note(line)


def patch_printer(c, ca_pem_path):
    ip = c["printer_ip"]
    with open(ca_pem_path, "rb") as f:
        ca = f.read().strip()
    con = Console(ip, c["telnet_password"], c["debug_code"])
    try:
        blob, missing = read_store(con, c, ip)
        slots, installed, small, stores = find_slots(blob, c["slot_name"], ca)
        report_scan(stores, missing, c["store_lo"])
        if not slots and installed:
            GATE.checked(was_missing=False)
            return True, "The bridge certificate is installed."
        if not slots and small:
            return False, "None of the printer's certificates is long enough to hold the bridge certificate."
        if not slots and missing:
            return False, ("Part of the printer's memory could not be read, so its certificate store "
                           "was not found. Restart the printer and check again.")
        if not slots:
            return False, ("The printer answered, but its certificate store was not found in memory. "
                           "Restart the printer and check again. If that does not help, this model or "
                           "firmware may store it elsewhere.")
        good = True
        for n, (off, L, name) in enumerate(slots):
            addr = c["store_lo"] + off
            note("replacing %s at %#x" % (short_name(name), addr))
            new = ca + b"\n" * (L - len(ca))
            progress(60 + 35 * n / len(slots), "Writing the certificate")
            con.put(addr, new, n / len(slots), 1 / len(slots))
            ok = con.dump(addr, L) == new
            good = good and ok
            note("patched slot %#x (%d B): %s" % (addr, L, "verified" if ok else "MISMATCH"),
                 "info" if ok else "error")
        progress(98, "Verifying the certificate")
        if good:
            GATE.checked(was_missing=True)
            return True, "The bridge certificate is installed."
        return False, "The certificate was written but did not read back correctly. Restart the printer."
    finally:
        con.close()


def check_printer(ca_pem_path):
    """One pass with the settings as they are now, including any UI change."""
    c = cfg()
    ip = c["printer_ip"]
    if not ip:
        PRINTER.update(ip="", state="unset", message="", checked_at=None)
        return
    if ip != PRINTER["ip"] or PRINTER["state"] == "unset":
        PRINTER.update(ip=ip, state="checking", message="", checked_at=None)
    before = PRINTER["state"], PRINTER["message"]
    # A printer that is connected has the certificate, so the check can wait, unless the
    # certificate was just removed by a download and nothing works until it is back.
    if not GATE.restoring:
        progress(1, "Waiting for the printer to finish its work")
        PRINTER_BUSY.wait()
        if cfg()["printer_ip"] != ip:
            WAKE.set()
            return
    progress(2, "Connecting to the printer")
    try:
        ok, msg = patch_printer(c, ca_pem_path)
    except Superseded:
        WAKE.set()
        return
    except OSError as e:
        tlog("*", "connection failed: %s" % e)
        ok, msg = False, ("No answer on the telnet port (23). Check the address, "
                          "and that the printer is on and awake.")
    except Exception as e:
        tlog("*", "check failed: %r" % (e,))
        ok, msg = False, "The check failed: %s" % clean(repr(e), 160)
    if cfg()["printer_ip"] != ip:               # changed during the last step
        WAKE.set()
        return
    state = "patched" if ok else "failed"
    if ok and GATE.restoring:                   # look once more when the printer has settled
        state, msg = "checking", before[1]
        time.sleep(1)
        WAKE.set()
    PRINTER.update(state=state, message=msg, checked_at=time.time())
    if (state, msg) != before and state != "checking":                  # log changes, not every repeat
        note("%s: %s" % (ip, msg), "info" if ok else "error")


def watcher(ca_pem_path):
    while True:
        WAKE.clear()
        try:
            check_printer(ca_pem_path)
        except Exception as e:
            STATS["errors"] += 1
            note("watcher error: %r" % (e,), "error")
        WAKE.wait(max(MIN_WATCH, int(cfg()["watch_seconds"])))


# ------------------------------------------------------------------ web -----
WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
STATIC = {"/style.css": "text/css; charset=utf-8",
          "/app.js": "text/javascript; charset=utf-8",
          "/login.js": "text/javascript; charset=utf-8",
          "/archivo.woff2": "font/woff2"}
MAX_BODY = 4096
COOKIE = "webconnect_session"
SESSION_SECONDS = 7 * 86400
LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".home.arpa", ".localdomain", ".fritz.box")
HOSTNAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")


class Sessions:
    """Login sessions plus a brake on password guessing, all in memory."""
    TRIES, LOCK_SECONDS = 5, 30

    def __init__(self):
        self.lock = threading.Lock()
        self.tokens = {}
        self.fails = {}

    def login(self, password, ip):
        """Returns (token, seconds to wait); both empty means a wrong password."""
        now = time.monotonic()
        with self.lock:
            self.fails = {k: v for k, v in self.fails.items() if v[1] > now}
            count, until = self.fails.get(ip, (0, 0))
            if count >= self.TRIES:
                return None, int(until - now) + 1
            if not hmac.compare_digest(hashlib.sha256(password.encode()).digest(),
                                       hashlib.sha256(UI_PASSWORD.encode()).digest()):
                self.fails[ip] = (count + 1, now + self.LOCK_SECONDS)
                return None, 0
            self.fails.pop(ip, None)
            self.tokens = {k: v for k, v in self.tokens.items() if v > now}
            token = secrets.token_urlsafe(32)
            self.tokens[token] = now + SESSION_SECONDS
            return token, 0

    def valid(self, token):
        with self.lock:
            return self.tokens.get(token, 0) > time.monotonic()

    def drop(self, token):
        with self.lock:
            self.tokens.pop(token, None)


SESSIONS = Sessions()


def host_ok(header):
    """Without a password, refuse public names: a web page could otherwise point its
    own domain at this machine (DNS rebinding) and use the UI from a visitor's browser."""
    try:
        name = (urlsplit("//" + header).hostname or "").rstrip(".")
    except ValueError:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    return bool(name) and ("." not in name or name.endswith(LOCAL_SUFFIXES) or name in UI_HOSTS)


def parse_settings(form):
    """Validated settings from the UI; raises ValueError with a message for the user."""
    ip = form.get("printer_ip")
    ip = ip.strip() if isinstance(ip, str) else ""
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            # all-numeric names are mistyped addresses, not hostnames
            if not HOSTNAME.fullmatch(ip) or re.fullmatch(r"[0-9.]+", ip):
                raise ValueError("Enter an address like 192.168.0.8.") from None
    watch = str(form.get("watch_seconds", "")).strip()
    if not re.fullmatch(r"[0-9]{1,6}", watch) or not MIN_WATCH <= int(watch) <= MAX_WATCH:
        raise ValueError("Enter a check interval from %d to %d seconds." % (MIN_WATCH, MAX_WATCH))
    return {"printer_ip": ip, "watch_seconds": int(watch)}


class UI(BaseHTTPRequestHandler):
    server_version = "webconnect-bridge"
    sys_version = ""
    timeout = 15

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", headers=()):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                         "img-src data:; connect-src 'self'; form-action 'self'; "
                         "base-uri 'none'; frame-ancestors 'none'")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def _json(self, code, obj, headers=()):
        self._send(code, json.dumps(obj), "application/json", headers)

    def _file(self, name, ctype="text/html; charset=utf-8"):
        with open(os.path.join(WEB, name), "rb") as f:
            self._send(200, f.read(), ctype)

    def _token(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return ""

    def _authed(self):
        return not UI_PASSWORD or SESSIONS.valid(self._token())

    def _host_ok(self):
        if UI_PASSWORD or host_ok(self.headers.get("Host", "")):
            return True
        self._send(421, "This name is not allowed. Open the bridge by its IP address, "
                        "add the name to UI_HOSTS, or set UI_PASSWORD.")
        return False

    def _same_origin(self):
        site = self.headers.get("Sec-Fetch-Site")
        if site:
            return site == "same-origin"
        origin = self.headers.get("Origin")
        return origin is None or urlsplit(origin).netloc == self.headers.get("Host")

    def _body(self):
        """The JSON object sent, or None after an error response."""
        if self.headers.get_content_type() != "application/json":
            self._json(415, {"error": "Send JSON."})
            return None
        size = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[0-9]{1,9}", size) or int(size) > MAX_BODY:
            self._json(413, {"error": "The request is too large."})
            return None
        try:
            form = json.loads(self.rfile.read(int(size)) or b"{}")
            if isinstance(form, dict):
                return form
        except (ValueError, RecursionError):
            pass
        self._json(400, {"error": "The request is not valid JSON."})
        return None

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/healthz":
            return self._send(200, "ok")
        if not self._host_ok():
            return
        if path in STATIC:
            return self._file(path[1:], STATIC[path])
        if path == "/login":
            if self._authed():
                return self._send(303, headers=[("Location", "/")])
            return self._file("login.html")
        if not self._authed():
            if path == "/":
                return self._send(303, headers=[("Location", "/login")])
            return self._json(401, {"error": "Sign in first."})
        if path == "/":
            return self._file("index.html")
        if path == "/status.json":
            c, ai = cfg(), ai_settings()
            return self._json(200, {
                "now": time.time(), "uptime": int(time.time() - STATS["started"]),
                "printer": PRINTER, "progress": PROGRESS, "link": LINK, "traffic": STATS, "events": list(EVENTS),
                "settings": {k: c[k] for k in ("printer_ip", "watch_seconds", "proxy_port")},
                "password": bool(UI_PASSWORD),
                "certset": {"serving": SERVE_CERTSET, "version": CERTSET["version"], "error": CERTSET["error"]},
                "paperless": {"url": c["paperless_url"], "ready": PAPERLESS.enabled(),
                              "people": [{"id": p.id, "name": p.name} for p in paperless_settings()[1]]},
                "ai": {"provider": ai.provider, "model": ai.model, "url": ai.url, "key": bool(ai.key)}, "recording": RECORDER.status()})
        if path == "/telnet.log":
            return self._send(200, "Telnet log, times in UTC.  > sent   < received   * remark\n\n"
                              + ("\n".join(TELNET_LOG) or "Nothing yet. Save a printer address first.") + "\n")
        if path == "/recording.txt":
            return self._send(200, RECORDER.text())
        if path == "/recording.zip":
            return self._send(200, RECORDER.zip(), "application/zip",
                              [("Content-Disposition", 'attachment; filename="webconnect-recording.zip"')])
        if path == "/ca.pem":
            with open(os.path.join(DATA, "ca.pem"), "rb") as f:
                return self._send(200, f.read(), "application/x-pem-file",
                                  [("Content-Disposition", 'attachment; filename="ca.pem"')])
        self._send(404, "Not found")

    def do_POST(self):
        if not self._host_ok():
            return
        if not self._same_origin():
            return self._json(403, {"error": "Cross-site request refused."})
        form = self._body()
        if form is None:
            return
        if self.path == "/login" and UI_PASSWORD:
            token, wait = SESSIONS.login(str(form.get("password", "")), self.client_address[0])
            if wait:
                return self._json(429, {"error": "Too many attempts. Try again in %d seconds." % wait},
                                  [("Retry-After", str(wait))])
            if not token:
                note("wrong UI password from %s" % self.client_address[0], "error")
                return self._json(401, {"error": "That password is wrong."})
            return self._json(200, {}, [("Set-Cookie", "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict"
                                         % (COOKIE, token, SESSION_SECONDS))])
        if not self._authed():
            return self._json(401, {"error": "Sign in first."})
        if self.path == "/logout":
            SESSIONS.drop(self._token())
            return self._json(200, {}, [("Set-Cookie", COOKIE + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")])
        if self.path == "/config":
            try:
                new = parse_settings(form)
            except ValueError as e:
                return self._json(400, {"error": str(e)})
            save_cfg(new)
            PRINTER.update(ip=new["printer_ip"], message="", checked_at=None,
                           state="checking" if new["printer_ip"] else "unset")
            progress(0, "Starting the check")
            note("settings saved: printer %s" % (new["printer_ip"] or "unset"))
            WAKE.set()
            return self._json(200, {})
        if self.path == "/check":
            if not cfg()["printer_ip"]:
                return self._json(400, {"error": "Save the printer's address first."})
            PRINTER["state"] = "checking"
            progress(0, "Starting the check")
            WAKE.set()
            return self._json(200, {})
        if self.path == "/paperless":
            return self._save_paperless(form)
        if self.path == "/paperless/remove":
            return self._remove_person(form)
        if self.path == "/ai":
            return self._save_ai(form)
        if self.path == "/record":
            if not isinstance(form.get("on"), bool):
                return self._json(400, {"error": "Send on as true or false."})
            if form["on"]:
                RECORDER.start()
            else:
                RECORDER.stop()
            note("traffic recording %s" % ("started" if form["on"] else "stopped"))
            return self._json(200, {})
        if self.path == "/record/delete":
            RECORDER.stop()
            RECORDER.clear()
            note("traffic recording deleted")
            return self._json(200, {})
        self._json(404, {"error": "Not found"})


    def _save_ai(self, form):
        provider, key, model, url = (form.get(k, "").strip() if isinstance(form.get(k, ""), str) else ""
                                     for k in ("provider", "key", "model", "url"))
        old = ai_settings()
        if not provider:
            save_cfg({"ai_provider": "", "ai_key": "", "ai_model": "", "ai_url": ""})
            note("sorting with AI switched off")
            return self._json(200, {})
        try:
            if provider == sorter.CLAUDE:
                url, model = "", model or sorter.CLAUDE_MODEL
            elif provider == sorter.COMPATIBLE:
                try:
                    url = paperless.check_url(url or sorter.OPENAI_URL)
                except paperless.PaperlessError:
                    raise sorter.SortError("Enter an address like http://192.168.0.5:11434/v1.") from None
            else:
                raise sorter.SortError("Choose an AI service.")
            if not re.fullmatch(r"[\w.:/@+-]{1,120}", model, re.A):
                raise sorter.SortError("Enter the name of the model.")
            if key and not re.fullmatch(r"[!-~]{8,500}", key):
                raise sorter.SortError("The API key contains unexpected characters.")
            if not key:
                # the stored key only ever goes back to the service it was entered for
                key = old.key if (provider, url) == (old.provider, old.url) else ""
                if not key and (provider == sorter.CLAUDE or url == sorter.OPENAI_URL):
                    raise sorter.SortError("Enter the API key for this service.")
            sorter.test(sorter.Settings(provider, key, model, url))
        except sorter.SortError as e:
            return self._json(400, {"error": str(e)})
        save_cfg({"ai_provider": provider, "ai_key": key, "ai_model": model, "ai_url": url})
        note("sorting with AI is on: %s" % model)
        return self._json(200, {})

    def _save_paperless(self, form):
        """Connect Paperless, and add or update the person the token belongs to."""
        url, token, name = (form.get(k, "").strip() if isinstance(form.get(k, ""), str) else ""
                            for k in ("url", "token", "name"))
        old_url, people = paperless_settings()
        if not url:
            save_people("", [])
            note("Paperless button removed")
            return self._json(200, {})
        try:
            url = paperless.check_url(url)
            if url != old_url:
                people = []         # stored tokens never go to an address someone just typed in
            if token:
                paperless.test(url, paperless.check_token(token))
                people = [named(url, p) for p in people if p.token != token]
                people = paperless.add_person(people, paperless.identify(url, token, name))
            elif people:
                for p in people:
                    try:
                        paperless.test(url, p.token)
                    except paperless.PaperlessError as e:
                        raise paperless.PaperlessError("%s: %s" % (p.name, e)) from None
            else:
                raise paperless.PaperlessError("Enter the API token for this address.")
        except paperless.PaperlessError as e:
            return self._json(400, {"error": str(e)})
        if token:
            save_people(url, people)
            note("Paperless connected at %s for %s" % (url, ", ".join(p.name for p in people)))
        return self._json(200, {})

    def _remove_person(self, form):
        url, people = paperless_settings()
        left = [p for p in people if p.id != form.get("id")]
        if len(left) == len(people):
            return self._json(404, {"error": "This person is not in the list anymore."})
        save_people(url if left else "", left)
        note("%s no longer receives scans" % next(p.name for p in people if p not in left))
        return self._json(200, {})


def version():
    """Short code for the program files, to tell which version runs and spot mixed ones."""
    here = os.path.dirname(os.path.abspath(__file__))
    digest = hashlib.sha256()
    for folder, ext in ((here, ".py"), (WEB, "")):
        for name in sorted(os.listdir(folder)):
            path = os.path.join(folder, name)
            if name.endswith(ext) and os.path.isfile(path):
                with open(path, "rb") as f:
                    digest.update(name.encode() + b"\0" + f.read())
    return digest.hexdigest()[:8]


def main():
    note("webconnect-bridge, version code %s" % version())
    c = cfg()
    ca_pem, leaf_p, leaf_key = ensure_certs(c)
    threading.Thread(target=proxy_loop, args=(c, leaf_p, leaf_key), daemon=True).start()
    threading.Thread(target=watcher, args=(ca_pem,), daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", c["ui_port"]), UI)
    note("web UI on :%d  (printer %s, password %s)" % (
        c["ui_port"], c["printer_ip"] or "unset", "on" if UI_PASSWORD else "off"))
    srv.serve_forever()


if __name__ == "__main__":
    main()
