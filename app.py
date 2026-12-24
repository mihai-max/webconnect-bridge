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
4. Serves a small web UI with status, the CA download and a manual re-patch.

No crypto is done "by hand": TLS is Python's ssl, the CA/leaf is `cryptography`.
"""
import hashlib
import json
import os
import re
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

DATA = os.environ.get("DATA_DIR", "/data")
os.makedirs(DATA, exist_ok=True)

DEFAULTS = {
    "printer_ip": os.environ.get("PRINTER_IP", ""),
    "proxy_port": int(os.environ.get("PROXY_PORT", "8080")),
    "ui_port": int(os.environ.get("UI_PORT", "8088")),
    "telnet_password": os.environ.get("TELNET_PASSWORD", "access"),
    "debug_code": "640184.571119",
    "store_lo": 0x4A600000,
    "store_hi": 0x4A700000,
    "slot_name": "GlobalSign Root CA",
    "watch_seconds": 120,
    "sans": ["moi.bwc.brother.com", "connections.brother.com",
             "ppv.bwc.brother.com", "mail.bwc.brother.com"],
}
CFG_PATH = os.path.join(DATA, "config.json")


def cfg():
    c = dict(DEFAULTS)
    try:
        c.update(json.load(open(CFG_PATH)))
    except Exception:
        pass
    return c


def save_cfg(patch):
    c = cfg()
    c.update(patch)
    json.dump(c, open(CFG_PATH, "w"), indent=2)
    return c


# ----------------------------------------------------------------- stats -----
STATS = {"started": time.time(), "conns": 0, "tls": 0, "bytes_up": 0,
         "bytes_down": 0, "last": "", "errors": 0, "patched": None,
         "last_patch": "", "events": []}


def note(msg):
    line = "%s  %s" % (datetime.now().strftime("%H:%M:%S"), msg)
    STATS["last"] = line
    STATS["events"].append(line)
    del STATS["events"][:-120]
    print(line, flush=True)


# ---------------------------------------------------------------- certs -----
def ensure_certs(c):
    ca_key_p = os.path.join(DATA, "ca.key")
    ca_pem_p = os.path.join(DATA, "ca.pem")
    leaf_p = os.path.join(DATA, "leaf.pem")          # leaf + CA chain
    leaf_key_p = os.path.join(DATA, "leaf.key")
    if all(os.path.exists(p) for p in (ca_key_p, ca_pem_p, leaf_p, leaf_key_p)):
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
    open(ca_key_p, "wb").write(ca_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    open(ca_pem_p, "wb").write(ca.public_bytes(pem))
    open(leaf_key_p, "wb").write(leaf_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))
    # chain: leaf first, then CA (some stacks need the issuer in the handshake)
    open(leaf_p, "wb").write(leaf.public_bytes(pem) + ca.public_bytes(pem))
    note("generated CA + leaf for moi.bwc.brother.com")
    return ca_pem_p, leaf_p, leaf_key_p


# ---------------------------------------------------------------- proxy -----
HEX = re.compile(rb"^([0-9A-Fa-f]{8}):\s((?:[0-9A-Fa-f]{2} ){1,16})")


def read_head(s, limit=8192):
    d = b""
    while b"\r\n\r\n" not in d and len(d) < limit:
        try:
            b = s.recv(1024)
        except Exception:
            return d
        if not b:
            return d
        d += b
    return d


def pump(src, dst, updown):
    while True:
        try:
            d = src.recv(8192)
        except Exception:
            return
        if not d:
            return
        STATS["bytes_up" if updown else "bytes_down"] += len(d)
        try:
            dst.sendall(d)
        except Exception:
            return


def handle(conn, ctx):
    try:
        head = read_head(conn)
        if not head:
            conn.close(); return
        line = head.split(b"\r\n")[0].decode("latin-1")
        if line.upper().startswith("CONNECT"):
            host = line.split()[1].split(":")[0]
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            t = ctx.wrap_socket(conn, server_side=True)
            STATS["tls"] += 1
            try:
                peer = t.version()
            except Exception:
                peer = "?"
            up = ssl.create_default_context().wrap_socket(
                socket.create_connection((host, 443), 10), server_hostname=host)
            note("TLS %s -> %s (modern TLS ok)" % (peer, host))
            threading.Thread(target=pump, args=(t, up, True), daemon=True).start()
            pump(up, t, False)
        else:
            url = line.split()[1]
            host = urlsplit(url).hostname
            up = socket.create_connection((host, 80), 10)
            up.sendall(head)
            note("HTTP %s" % url)
            threading.Thread(target=pump, args=(conn, up, True), daemon=True).start()
            pump(up, conn, False)
    except Exception as e:
        STATS["errors"] += 1
        note("conn error: %r" % (e,))
    finally:
        try:
            conn.close()
        except Exception:
            pass


def proxy_loop(c, ca_pem, leaf_p, leaf_key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("ALL:@SECLEVEL=0")          # old printer: TLS 1.0 + SHA1 ciphers
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.load_cert_chain(leaf_p, leaf_key)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", c["proxy_port"]))
    srv.listen(32)
    note("proxy listening on :%d" % c["proxy_port"])
    while True:
        conn, _ = srv.accept()
        STATS["conns"] += 1
        threading.Thread(target=handle, args=(conn, ctx), daemon=True).start()


# -------------------------------------------------------------- printer -----
class Console:
    def __init__(self, ip, password, code):
        self.s = socket.create_connection((ip, 23), timeout=8)
        self.s.settimeout(0.6)
        self._read(1.0)
        self.s.sendall(b"\r\n"); self._read(0.8)
        self.s.sendall(password.encode() + b"\r\n"); self._read(1.2)
        for _ in range(2):                      # the code must go twice
            self.s.sendall(("SET USER %s\r\n" % code).encode()); self._read(0.8)

    def _read(self, t=0.8):
        time.sleep(t)
        out = b""
        try:
            while True:
                d = self.s.recv(65536)
                if not d:
                    break
                out += d
        except Exception:
            pass
        return out.decode("latin-1", "replace")

    def dump(self, addr, size):
        self.s.sendall(("Dump %X %X\r" % (addr, size)).encode())
        buf = self._read(0.9)
        out = bytearray()
        for line in buf.split("\n"):
            m = HEX.match(line.strip().encode())
            if m:
                out += bytes(int(x, 16) for x in m.group(2).split())
        return bytes(out)

    def put(self, addr, data):
        sent = 0
        for i in range(len(data)):
            self.s.sendall(("Modify %X %02x byte\r" % (addr + i, data[i])).encode())
            sent += 1
            if sent % 16 == 0:
                time.sleep(0.08); self._read(0.0)

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


def find_slot(blob, slot_name):
    for m in re.finditer(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", blob, re.S):
        try:
            x = x509.load_pem_x509_certificate(m.group(0))
        except Exception:
            continue
        subj = x.subject.rfc4514_string()
        if "WebConnect Bridge" in subj:
            return "patched", None, None
        if slot_name in subj:
            return "slot", m.start(), len(m.group(0))
    return "none", None, None


def patch_printer(c, ca_pem_path):
    ip = c["printer_ip"]
    if not ip:
        return False, "no printer IP set"
    ca = open(ca_pem_path, "rb").read().strip()
    blob = b""
    con = Console(ip, c["telnet_password"], c["debug_code"])
    try:
        a, hi, step = c["store_lo"], c["store_hi"], 0x8000
        while a < hi:
            n = min(step, hi - a)
            d = con.dump(a, n)
            blob += d if len(d) == n else b"\x00" * n
            a += n
        state, off, L = find_slot(blob, c["slot_name"])
        if state == "patched":
            STATS["patched"] = True; STATS["last_patch"] = "already"
            return True, "already patched"
        if state != "slot":
            return False, "cert store not found in %#x..%#x" % (c["store_lo"], c["store_hi"])
        addr = c["store_lo"] + off
        if len(ca) > L:
            return False, "CA (%d B) larger than slot (%d B)" % (len(ca), L)
        new = ca + b"\n" * (L - len(ca))
        con.put(addr, new)
        got = con.dump(addr, L)
        ok = got == new
        STATS["patched"] = ok
        STATS["last_patch"] = "ok %s" % datetime.now().strftime("%H:%M:%S")
        note("patched slot %#x (%d B): %s" % (addr, L, "verified" if ok else "MISMATCH"))
        return ok, ("patched %#x, verified" % addr) if ok else "write mismatch"
    finally:
        con.close()


def watcher(c, ca_pem_path):
    while True:
        try:
            if c["printer_ip"]:
                ok, msg = patch_printer(c, ca_pem_path)
                if not ok:
                    note("watcher: " + msg)
        except Exception as e:
            STATS["errors"] += 1
            note("watcher error: %r" % (e,))
        time.sleep(max(30, int(c["watch_seconds"])))


# ------------------------------------------------------------------ web -----
PAGE = """<!doctype html><html><head><meta charset=utf-8>
<title>webconnect-bridge</title><style>
body{background:#0f1317;color:#dfe7ee;font:13px/1.5 ui-monospace,Consolas,monospace;margin:0;padding:24px}
h1{font-size:16px;margin:0 0 16px;color:#fff}
.card{background:#141b22;border:1px solid #2b3641;border-radius:8px;padding:16px;margin-bottom:14px}
.k{color:#8b98a5;display:inline-block;width:190px}
.ok{color:#3fb950}.bad{color:#f0883e}.muted{color:#8b98a5}
input{background:#0d1117;border:1px solid #2b3641;color:#dfe7ee;padding:5px 8px;border-radius:5px}
button{background:#2f81f7;border:0;color:#fff;padding:6px 12px;border-radius:5px;cursor:pointer}
pre{white-space:pre-wrap;color:#8b98a5;margin:0}
a{color:#58a6ff}
</style></head><body>
<h1>webconnect-bridge &mdash; Brother Web Connect bridge</h1>
<div class=card id=st>loading&hellip;</div>
<div class=card>
 <form method=post action=/config>
  <div><span class=k>Printer IP</span><input name=printer_ip value="__IP__" placeholder="192.168.0.8"></div>
  <div><span class=k>Re-patch every (s)</span><input name=watch_seconds value="__WATCH__" size=6></div>
  <p class=muted>Point the printer's proxy at this host:__PROXY__ (Network &rarr; Protocol &rarr; Proxy).</p>
  <button>save</button>
 </form>
</div>
<div class=card>
 <span class=k>Root CA</span><a href=/ca.pem>download ca.pem</a> &mdash; import it if you want, the bridge patches the printer itself
 <div style="margin-top:10px"><form method=post action=/patch style="display:inline"><button>patch printer now</button></form></div>
</div>
<div class=card><span class=k>Events</span><pre id=ev></pre></div>
<script>
async function tick(){
 const r=await fetch('/status.json');const s=await r.json();
 const p=s.patched===true?'<span class=ok>patched</span>':(s.patched===false?'<span class=bad>not patched</span>':'<span class=muted>unknown</span>');
 document.getElementById('st').innerHTML=
  '<div><span class=k>state</span>'+p+'</div>'+
  '<div><span class=k>connections</span>'+s.conns+' ('+s.tls+' TLS)</div>'+
  '<div><span class=k>traffic</span>'+s.bytes_down+' B down / '+s.bytes_up+' B up</div>'+
  '<div><span class=k>errors</span>'+s.errors+'</div>'+
  '<div><span class=k>uptime</span>'+s.uptime+' s</div>'+
  '<div><span class=k>last</span>'+ (s.last||'-') +'</div>';
 document.getElementById('ev').textContent=(s.events||[]).slice(-18).join('\\n');
}
tick();setInterval(tick,3000);
</script></body></html>"""


class UI(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        c = cfg()
        if self.path.startswith("/status.json"):
            s = dict(STATS)
            s["uptime"] = int(time.time() - STATS["started"])
            return self._send(200, json.dumps(s), "application/json")
        if self.path.startswith("/ca.pem"):
            try:
                return self._send(200, open(os.path.join(DATA, "ca.pem"), "rb").read(),
                                  "application/x-pem-file")
            except Exception:
                return self._send(404, "no CA yet")
        if self.path.startswith("/events"):
            return self._send(200, "\n".join(STATS["events"]), "text/plain")
        page = (PAGE.replace("__IP__", c["printer_ip"] or "")
                    .replace("__WATCH__", str(c["watch_seconds"]))
                    .replace("__PROXY__", str(c["proxy_port"])))
        self._send(200, page)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode()
        form = {}
        for kv in body.split("&"):
            if "=" in kv:
                k, v = kv.split("=", 1)
                form[k.replace("+", " ")] = v.replace("+", " ").replace("%2F", "/")
        if self.path.startswith("/config"):
            save_cfg({"printer_ip": form.get("printer_ip", "").strip(),
                      "watch_seconds": int(form.get("watch_seconds") or 120)})
            note("config saved: printer %s" % form.get("printer_ip", ""))
        elif self.path.startswith("/patch"):
            c = cfg()
            try:
                ok, msg = patch_printer(c, os.path.join(DATA, "ca.pem"))
                note("manual patch: " + msg)
            except Exception as e:
                note("manual patch failed: %r" % (e,))
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()


def main():
    c = cfg()
    ca_pem, leaf_p, leaf_key = ensure_certs(c)
    threading.Thread(target=proxy_loop, args=(c, ca_pem, leaf_p, leaf_key), daemon=True).start()
    threading.Thread(target=watcher, args=(c, ca_pem), daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", c["ui_port"]), UI)
    note("web UI on :%d  (printer %s)" % (c["ui_port"], c["printer_ip"] or "unset"))
    srv.serve_forever()


if __name__ == "__main__":
    main()
