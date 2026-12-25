"""Run with: python -m unittest discover tests"""
import gzip
import http.client
import io
import json
import os
import random
import re
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
import unittest
import warnings
import zipfile
from unittest import mock

TMP = tempfile.TemporaryDirectory()
os.environ.update(DATA_DIR=TMP.name, PRINTER_IP="", UI_PASSWORD="")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
warnings.simplefilter("ignore", DeprecationWarning)
import app  # noqa: E402
import recording  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

LO = 0x4A600000
app.DEFAULTS.update(store_lo=LO, store_hi=LO + 0x2000)


def wait_for(check, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return False


def fast_read(self, t=0.8):
    self.s.settimeout(0.05 if t else 0.001)
    out = b""
    try:
        while d := self.s.recv(65536):
            out += d
    except OSError:
        pass
    return out.decode("latin-1")


def old_root(cn="GlobalSign Root CA", days=9, pad=40):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test nv-sa " + "x" * pad),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = app.datetime.now(app.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1).not_valid_before(now - app.timedelta(days=99))
            .not_valid_after(now + app.timedelta(days=days))
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).strip()


class FakePrinter:
    """Speaks just enough of the debug console: Dump and Modify on a block of memory."""

    def __init__(self, ip, port, store=None, max_dump=0x8000, echo=False):
        self.connections = 0
        self.echo, self.commands, self.lose = echo, [], 0
        self.max_dump = max_dump
        self.mem = bytearray(0x4000)
        store = store or old_root()
        self.mem[0x103:0x103 + len(store)] = store
        self.srv = socket.create_server((ip, port))
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.talk, args=(conn,), daemon=True).start()

    def talk(self, conn):
        with conn, conn.makefile("rb") as f:
            for line in iter(lambda: self.line(f), None):
                self.commands.append(line)
                if self.echo:
                    conn.sendall(line + b"\r\n")
                m = re.match(rb"Dump (\w+) (\w+)", line)
                if m:
                    a, n = int(m[1], 16) - LO, min(int(m[2], 16), self.max_dump)
                    conn.sendall(b"".join(
                        b"%08X: %s  ....\r\n" % (LO + i, b"".join(b"%02x " % x for x in self.mem[i:min(i + 16, a + n)]))
                        for i in range(a, a + n, 16)))
                m = re.match(rb"Modify (\w+) (\w+) byte", line)
                if m and self.lose:                 # a command that gets lost
                    self.lose -= 1
                elif m:
                    self.mem[int(m[1], 16) - LO] = int(m[2], 16)

    @staticmethod
    def line(f):
        out = b""
        while (c := f.read(1)) not in (b"\r", b"\n"):
            if not c:
                return None
            out += c
        return out


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca, cls.leaf, cls.key = app.ensure_certs(app.cfg())
        cls.ui = app.ThreadingHTTPServer(("127.0.0.1", 0), app.UI)
        cls.port = cls.ui.server_address[1]
        threading.Thread(target=cls.ui.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.ui.shutdown()
        cls.ui.server_close()

    def setUp(self):
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(app, "SESSIONS", app.Sessions()).start()
        mock.patch.object(app, "RECORDER", app.Recorder()).start()
        mock.patch.object(app, "PRINTER_BUSY", app.Busy()).start()
        mock.patch.object(app, "GATE", app.Gate()).start()
        mock.patch.object(app.Gate, "SETTLE", 0).start()
        app.KNOWN.clear()
        app.write_private(app.CFG_PATH, b"{}")
        app.save_cfg({"printer_ip": "", "watch_seconds": 120})
        app.PRINTER.update(ip="", state="unset", message="", checked_at=None)

    def req(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {k.replace("_", "-"): v for k, v in headers.items()}
        if body is not None:
            h.setdefault("Content-Type", "application/json")
            body = body if isinstance(body, (str, bytes)) else json.dumps(body)
        c.request(method, path, body, h)
        r = c.getresponse()
        r.body = r.read()
        c.close()
        return r


class Printer(Base):
    def setUp(self):
        super().setUp()
        mock.patch.object(app.Console, "_read", fast_read).start()
        mock.patch.multiple(app.Console, IDLE=0.02, FIRST=0.05).start()

    def start_watcher(self):
        """The real loop, stopped at the end of the test."""
        class Stop(BaseException):
            pass
        done = False
        real = app.check_printer

        def check(path):
            if done:
                raise Stop
            real(path)
        mock.patch.object(app, "check_printer", check).start()

        def run():
            try:
                app.watcher(self.ca)
            except Stop:
                pass
        t = threading.Thread(target=run, daemon=True)
        t.start()

        def stop():
            nonlocal done
            done = True
            app.WAKE.set()
            t.join(10)
        self.addCleanup(stop)

    def test_new_address_from_ui_is_used_at_once(self):
        a = FakePrinter("127.0.0.2", 0)
        port = a.srv.getsockname()[1]
        b = FakePrinter("127.0.0.3", port)
        mock.patch.object(app, "TELNET_PORT", port).start()
        self.start_watcher()
        for ip, printer in (("127.0.0.2", a), ("127.0.0.3", b)):
            self.assertEqual(self.req("POST", "/config", {"printer_ip": ip, "watch_seconds": 86400}).status, 200)
            self.assertTrue(wait_for(lambda: app.PRINTER["ip"] == ip and app.PRINTER["state"] == "patched"), app.PRINTER)
            with open(self.ca, "rb") as f:
                self.assertIn(f.read().strip(), bytes(printer.mem))
        self.assertEqual(a.connections, 1)
        # a second check recognises our certificate and writes nothing
        before = bytes(b.mem)
        self.assertEqual(self.req("POST", "/check", {}).status, 200)
        self.assertTrue(wait_for(lambda: b.connections == 2 and app.PRINTER["state"] == "patched"))
        self.assertEqual(before, bytes(b.mem))

    def test_change_during_scan_abandons_old_printer(self):
        a = FakePrinter("127.0.0.2", 0)
        mock.patch.object(app, "TELNET_PORT", a.srv.getsockname()[1]).start()
        app.save_cfg({"printer_ip": "127.0.0.2"})
        before = bytes(a.mem)
        dump = app.Console.dump

        def change(con, addr, size):
            app.save_cfg({"printer_ip": "127.0.0.9"})
            return dump(con, addr, size)
        mock.patch.object(app.Console, "dump", change).start()
        mock.patch.dict(app.DEFAULTS, store_hi=LO + 0x10000).start()
        app.WAKE.clear()
        app.check_printer(self.ca)
        self.assertTrue(app.WAKE.is_set())
        self.assertEqual(before, bytes(a.mem))

    def check_once(self, **kw):
        p = FakePrinter("127.0.0.2", 0, **kw)
        mock.patch.object(app, "TELNET_PORT", p.srv.getsockname()[1]).start()
        app.save_cfg({"printer_ip": "127.0.0.2"})
        before = bytes(p.mem)
        app.check_printer(self.ca)
        with open(self.ca, "rb") as f:
            return p, before, f.read().strip()

    def test_other_root_is_used_when_the_usual_one_is_missing(self):
        certs = [old_root("Root A"), old_root("Root B", days=-5), old_root("Root C")]
        p, before, ca = self.check_once(store=b"\n".join(certs) + b"\n")
        self.assertEqual(app.PRINTER["state"], "patched", app.PRINTER)
        i = before.index(certs[1])                       # the expired one, and nothing else
        self.assertEqual(p.mem[i:i + len(certs[1])], ca.ljust(len(certs[1]), b"\n"))
        self.assertEqual(p.mem[:i], before[:i])
        self.assertEqual(p.mem[i + len(certs[1]):], before[i + len(certs[1]):])

    def test_every_copy_of_the_store_is_patched(self):
        """After the printer loads a new set, our certificate may only be in an old copy."""
        with open(self.ca, "rb") as f:
            ca = f.read().strip()
        old = b"\n".join([old_root("Old A"), ca.ljust(1300, b"\n"), old_root("Old B")]) + b"\n"
        new = b"\n".join(old_root("New %s" % x, days=n) for n, x in ((5, "A"), (3, "B"), (9, "C"))) + b"\n"
        mock.patch.dict(app.DEFAULTS, store_hi=LO + 0x3000).start()
        p, before, ca = self.check_once(store=old + bytes(700) + new)
        self.assertEqual(app.PRINTER["state"], "patched", app.PRINTER)
        self.assertEqual(bytes(p.mem).count(ca), 2)
        split = before.index(new)
        self.assertEqual(p.mem[:split], before[:split])                 # the old copy was fine
        written = [e["text"] for e in app.EVENTS if e["text"].startswith("replacing")]
        self.assertIn("New B", written[-1])
        app.EVENTS.clear()
        app.check_printer(self.ca)                                      # and that is enough
        self.assertFalse([e for e in app.EVENTS if "replacing" in e["text"]])

    def test_store_with_unreadable_certificates(self):
        """The set built into the printer: complete certificates that cannot be parsed here."""
        odd = b"-----BEGIN CERTIFICATE-----\n" + b"A" * 1300 + b"\n-----END CERTIFICATE-----"
        store = b"\n".join([odd, odd, old_root("Class 3"), odd]) + b"\n"
        p, before, ca = self.check_once(store=store)
        self.assertEqual(app.PRINTER["state"], "patched", app.PRINTER)
        self.assertIn(ca, bytes(p.mem))
        self.assertEqual(p.mem[0x103 + len(odd):0x103 + len(store)], before[0x103 + len(odd):0x103 + len(store)])
        text = "\n".join(e["text"] for e in app.EVENTS)
        self.assertIn("certificate store 1 of 1 at 0x4a600103: 4 certificates, WITHOUT the bridge certificate", text)

        p, before, _ = self.check_once(store=odd + b"\n" + odd + b"\n")       # too few to be a store
        self.assertEqual(app.PRINTER["state"], "failed")
        self.assertEqual(bytes(p.mem), before)

    def test_a_lone_unknown_certificate_is_left_alone(self):
        p, before, _ = self.check_once(store=old_root("Something else"))
        self.assertEqual(app.PRINTER["state"], "failed")
        self.assertEqual(bytes(p.mem), before)

    def test_certificate_from_another_installation_is_replaced(self):
        # as left behind by an earlier patch: shorter than its slot, padded with newlines
        other = old_root("WebConnect Bridge Root CA", pad=1) + b"\n" * 90
        p, before, ca = self.check_once(store=other + b"\n" + old_root("Next"))
        self.assertEqual(app.PRINTER["state"], "patched", app.PRINTER)
        self.assertIn(ca, bytes(p.mem))
        end = 0x103 + len(other)
        self.assertEqual(p.mem[end:], before[end:])

    def test_short_replies_are_read_again_in_pieces(self):
        p, _, ca = self.check_once(max_dump=0x1000)
        self.assertEqual(app.PRINTER["state"], "patched", app.PRINTER)
        self.assertIn(ca, bytes(p.mem))

    def test_progress_only_moves_forward(self):
        seen = []
        real = app.progress
        mock.patch.object(app, "progress", lambda p, step: (seen.append((int(p), step)), real(p, step))).start()
        self.check_once(max_dump=0x1000)
        percents = [p for p, _ in seen]
        self.assertEqual(percents, sorted(percents))
        self.assertTrue(0 < percents[0] and percents[-1] <= 100)
        self.assertEqual(list(dict.fromkeys(s for _, s in seen)),
                         ["Waiting for the printer to finish its work", "Connecting to the printer", "Reading the printer's memory",
                          "Writing the certificate", "Verifying the certificate"])
        self.assertEqual(json.loads(self.req("GET", "/status.json").body)["progress"]["percent"], percents[-1])

    def test_telnet_log(self):
        app.TELNET_LOG.clear()
        with mock.patch.dict(app.DEFAULTS, telnet_password="hunter2"):
            self.check_once(max_dump=0x1000)
        log = self.req("GET", "/telnet.log").body.decode()
        self.assertNotIn("hunter2", log)
        for part in ("> ********", "> SET USER", "> Dump 4A600000 2000", "INCOMPLETE",
                     "4096 of 4096 bytes received", "> Modify"):
            self.assertIn(part, log)
        self.assertLess(len(log.splitlines()), 60)

    def test_unreadable_memory_is_reported(self):
        p, before, _ = self.check_once(max_dump=0x800)
        self.assertIn("could not be read", app.PRINTER["message"])
        self.assertEqual(bytes(p.mem), before)

    def test_memory_is_left_alone_while_the_printer_works(self):
        a = FakePrinter("127.0.0.2", 0)
        mock.patch.object(app, "TELNET_PORT", a.srv.getsockname()[1]).start()
        mock.patch.object(app.Busy, "QUIET", 0.3).start()
        app.save_cfg({"printer_ip": "127.0.0.2"})
        with app.PRINTER_BUSY:
            check = threading.Thread(target=app.check_printer, args=(self.ca,))
            check.start()
            time.sleep(0.8)
            self.assertEqual(a.connections, 0)
        check.join(20)
        self.assertEqual((a.connections, app.PRINTER["state"]), (1, "patched"))

        # work that starts in the middle of a check ends the check
        app.PRINTER_BUSY.last = -99
        dump = app.Console.dump

        def interrupted(con, addr, size):
            app.PRINTER_BUSY.open = 1
            return dump(con, addr, size)
        app.KNOWN.clear()
        mock.patch.object(app.Console, "dump", interrupted).start()
        mock.patch.dict(app.DEFAULTS, store_hi=LO + 0x10000).start()
        app.WAKE.clear()
        app.check_printer(self.ca)
        self.assertTrue(app.WAKE.is_set())                      # and it is made up for later
        self.assertEqual(app.PRINTER["state"], "patched")

        # a connection that is never closed does not stop the checks for ever
        mock.patch.object(app.Busy, "PATIENCE", 0.1).start()
        before = a.connections
        mock.patch.object(app.Console, "dump", dump).start()
        app.check_printer(self.ca)
        self.assertEqual(a.connections, before + 1)

    def test_patch_after_a_download_does_not_wait(self):
        app.GATE.downloaded()
        with app.PRINTER_BUSY:
            p, _, ca = self.check_once()
            self.assertEqual(app.PRINTER["state"], "checking", app.PRINTER)
            self.assertIn(ca, bytes(p.mem))
            app.check_printer(self.ca)
        self.assertEqual(app.PRINTER["state"], "patched", app.PRINTER)
        self.assertFalse(app.GATE.allows())
        p.mem[:] = bytes(len(p.mem))                        # switched off and on again
        p.mem[0x103:0x103 + 1300] = old_root().ljust(1300, b"\n")
        app.check_printer(self.ca)
        self.assertTrue(app.GATE.allows())

    def test_no_waiting_when_the_reply_is_complete(self):
        """With the real pauses in place, a complete reply must not cost any."""
        mock.patch.multiple(app.Console, IDLE=5, FIRST=5).start()
        start = time.monotonic()
        p, _, ca = self.check_once(echo=True)
        self.assertEqual(app.PRINTER["state"], "patched", app.PRINTER)
        self.assertIn(ca, bytes(p.mem))
        self.assertLess(time.monotonic() - start, 20)

    def test_lost_commands_are_written_again(self):
        p = FakePrinter("127.0.0.2", 0)
        p.lose = 3
        mock.patch.object(app, "TELNET_PORT", p.srv.getsockname()[1]).start()
        app.save_cfg({"printer_ip": "127.0.0.2"})
        app.check_printer(self.ca)
        self.assertEqual(app.PRINTER["state"], "patched", app.PRINTER)
        with open(self.ca, "rb") as f:
            self.assertIn(f.read().strip(), bytes(p.mem))

    def test_later_checks_only_look_where_it_was(self):
        p, before, ca = self.check_once()

        def dumps():
            p.commands.clear()
            app.check_printer(self.ca)
            self.assertEqual(app.PRINTER["state"], "patched", app.PRINTER)
            return [c for c in p.commands if c.startswith(b"Dump")]
        self.assertEqual(dumps(), [b"Dump 4A600103 %X" % len(ca)])
        full = b"Dump 4A600000 2000"
        for forget in (app.recheck_soon, lambda: p.mem.__setitem__(slice(None), before)):
            forget()                                    # refused, switched off
            self.assertIn(full, dumps())
            self.assertNotIn(full, dumps())
        self.assertEqual(self.req("POST", "/check", {}).status, 200)
        self.assertIn(full, dumps())

    def test_unreachable_printer_is_reported(self):
        app.save_cfg({"printer_ip": "127.0.0.4"})
        mock.patch.object(app, "TELNET_PORT", 1).start()
        app.check_printer(self.ca)
        self.assertEqual(app.PRINTER["state"], "failed")
        self.assertIn("No answer", app.PRINTER["message"])


class WebSecurity(Base):
    def test_open_without_password(self):
        self.assertEqual(self.req("GET", "/").status, 200)
        self.assertEqual(self.req("GET", "/status.json").status, 200)

    def test_password_protects_everything_but_health_and_login(self):
        mock.patch.object(app, "UI_PASSWORD", "pässword").start()
        self.assertEqual(self.req("GET", "/").getheader("Location"), "/login")
        for path in ("/status.json", "/ca.pem", "/telnet.log", "/recording.txt", "/recording.zip", "/nope"):
            self.assertEqual(self.req("GET", path).status, 401, path)
        for path in ("/config", "/check", "/logout", "/record", "/record/delete", "/paperless", "/paperless/remove", "/ai"):
            self.assertEqual(self.req("POST", path, {}).status, 401, path)
        for path in ("/healthz", "/login", "/style.css"):
            self.assertEqual(self.req("GET", path).status, 200, path)
        self.assertEqual(self.req("GET", "/status.json", Cookie=app.COOKIE + "=").status, 401)
        self.assertEqual(self.req("POST", "/login", {"password": ""}).status, 401)

        r = self.req("POST", "/login", {"password": "pässword"})
        cookie = r.getheader("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        cookie = cookie.split(";")[0]
        body = self.req("GET", "/status.json", Cookie=cookie)
        self.assertEqual(body.status, 200)
        self.assertNotIn("pässword", json.loads(body.body).__repr__())
        self.assertEqual(self.req("POST", "/logout", {}, Cookie=cookie).status, 200)
        self.assertEqual(self.req("GET", "/status.json", Cookie=cookie).status, 401)

    def test_password_guessing_is_slowed(self):
        mock.patch.object(app, "UI_PASSWORD", "right").start()
        codes = [self.req("POST", "/login", {"password": "x"}).status for _ in range(6)]
        self.assertEqual(codes, [401] * 5 + [429])
        self.assertEqual(self.req("POST", "/login", {"password": "right"}).status, 429)

    def test_cross_site_requests_are_refused(self):
        body = {"printer_ip": "10.0.0.1", "watch_seconds": 60}
        own = "http://127.0.0.1:%d" % self.port
        for headers in ({"Origin": "http://evil.example"}, {"Origin": "null"}, {"Sec_Fetch_Site": "cross-site"},
                        {"Sec_Fetch_Site": "same-site", "Origin": own}):
            self.assertEqual(self.req("POST", "/config", body, **headers).status, 403, headers)
        # what a cross-site HTML form can send
        self.assertEqual(self.req("POST", "/config", "printer_ip=1", **{"Content-Type": "text/plain"}).status, 415)
        self.assertEqual(app.cfg()["printer_ip"], "")
        self.assertEqual(self.req("POST", "/config", body, Origin=own).status, 200)

    def test_dns_rebinding(self):
        self.assertEqual(self.req("GET", "/status.json", Host="evil.example:8088").status, 421)
        self.assertEqual(self.req("POST", "/check", {}, Host="evil.example").status, 421)
        for host in ("192.168.0.5:8088", "[::1]:8088", "nas", "nas.local:8088", "localhost"):
            self.assertEqual(self.req("GET", "/status.json", Host=host).status, 200, host)
        mock.patch.object(app, "UI_HOSTS", ["bridge.example"]).start()
        self.assertEqual(self.req("GET", "/status.json", Host="bridge.example").status, 200)

    def test_bad_input(self):
        good = {"printer_ip": "192.168.0.8", "watch_seconds": 120}
        for bad in ({"printer_ip": "<script>"}, {"printer_ip": "1.2.3"}, {"printer_ip": "a b"},
                    {"printer_ip": "a\r\nb"}, {"watch_seconds": "x"}, {"watch_seconds": 1}, {"watch_seconds": 1e9},
                    {"watch_seconds": -60}):
            self.assertEqual(self.req("POST", "/config", {**good, **bad}).status, 400, bad)
        self.assertEqual(self.req("POST", "/config", "{").status, 400)
        self.assertEqual(self.req("POST", "/config", "[" * 4000).status, 400)
        self.assertEqual(self.req("POST", "/config", "x" * 5000).status, 413)
        self.assertEqual(self.req("POST", "/config", "{}", Content_Length="-1").status, 413)
        self.assertEqual(app.cfg()["printer_ip"], "")

    def test_recording_switch(self):
        rec = app.RECORDER
        self.assertFalse(rec.on)
        self.assertIsNone(rec.open("http://x/"))
        self.assertEqual(self.req("POST", "/record", {"on": "yes"}).status, 400)
        self.assertEqual(self.req("POST", "/record", {"on": True}).status, 200)
        self.assertTrue(json.loads(self.req("GET", "/status.json").body)["recording"]["on"])
        c = rec.open("http://x.example/")
        rec.add(c, "bytes_up", b"GET / HTTP/1.1\r\nAuthorization: Bearer verysecret1\r\n\r\n")
        text = self.req("GET", "/recording.txt").body.decode()
        self.assertIn("GET / HTTP/1.1", text)
        self.assertNotIn("verysecret1", text)
        raw = zipfile.ZipFile(io.BytesIO(self.req("GET", "/recording.zip").body))
        self.assertIn(b"verysecret1", raw.read("001-x.example-sent.bin"))
        self.req("POST", "/record", {"on": False})
        rec.add(c, "bytes_up", b"late")
        self.assertNotIn(b"late", c["bytes_up"])
        self.req("POST", "/record/delete", {})
        self.assertEqual(rec.status()["connections"], 0)
        with mock.patch.object(recording, "RECORD_SECONDS", 0):
            rec.start()
            self.assertFalse(rec.on)

    def test_recording_is_limited(self):
        rec = app.RECORDER
        rec.start()
        c = rec.open("http://x/")
        with mock.patch.object(recording, "MAX_BYTES", 10):
            rec.add(c, "bytes_up", b"12345678")
            rec.add(c, "bytes_up", b"12345678")
        self.assertEqual((rec.bytes, rec.full, c["cut"]), (8, True, True))

    def test_recording_hides_logins(self):
        s = "S3cr3tValue"
        for text in ("Cookie: a=%s; b=1", "X-Auth-Token: %s", '{"access_token": "%s"}', '{"a":{"refreshToken":"%s"}}',
                     "/x?a=1&oauth_token=%s&b=2", "password=%s", "<SessionId>%s</SessionId>",
                     '<ns:token type="x">%s</ns:token>', '<user pin="%s"/>', "<pwd><![CDATA[%s]]></pwd>",
                     'Content-Disposition: form-data; name="token"\nContent-Type: text/plain\n\n%s\n', "x Bearer %s"):
            self.assertNotIn(s, recording.redact(text % s), text)
        self.assertNotIn("me@mail.example", recording.redact("to me@mail.example or me%40mail.example"))
        self.assertIn('"pin": "[hidden', recording.redact('{"pin": "1234"}'))
        for text in ("params=dbMibKey%%3A%s&x=1", "<Value>%s:abcdefghijklmnopqrstuvwxyz0123</Value>", "selectedAlbumId=%s"):
            self.assertNotIn(s, recording.redact(text % s), text)
        for text in ("<HexValue>%s</HexValue>", "User-Agent: Serio/1.00 (DCP-1/1.2) %s"):
            self.assertNotIn("0123456789ab", recording.redact(text % "0123456789ab"), text)
        for keep in ("shipping=fast", '{"status": "ok", "name": "Dropbox"}', "Content-Length: 12", "<name>Dropbox</name>"):
            self.assertEqual(recording.redact(keep), keep)

    def test_recording_reads_http(self):
        gz = gzip.compress(b'{"menu": "Dropbox", "token": "abcdef"}')
        stream = (b"HTTP/1.1 100 Continue\r\n\r\n"
                  b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s" % (len(gz), gz)
                  + b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
                  b"HTTP/1.0 200 OK\r\n\r\nto the end")
        got = recording.messages(stream, True)
        self.assertEqual(len(got), 4)
        self.assertIn('"menu": "Dropbox"', got[1])
        self.assertNotIn("abcdef", got[1])
        self.assertIn("Wikipedia", got[2])
        self.assertIn("to the end", got[3])
        form = (b'--B\r\nContent-Disposition: form-data; name="pin"\r\n\r\n98765\r\n--B\r\nContent-Disposition: form-data; '
                b'name="file"; filename="scan.jpg"\r\n\r\n\xff\xd8\xff\xe0' + bytes(range(256)) * 20 + b"\r\n--B--\r\n")
        up = (b"POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: %d\r\n\r\n%s"
              b"GET /next HTTP/1.1\r\n\r\n" % (len(form), form))
        got = recording.messages(up, False)
        self.assertEqual(len(got), 2)
        self.assertIn('filename="scan.jpg"', got[0])
        self.assertIn("[JPEG, 5124 bytes", got[0])
        self.assertNotIn("98765", got[0])

    def test_recording_survives_garbage(self):
        rnd = random.Random(1)
        base = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: a; boundary=B\r\n\r\n5\r\n--B\r\n\r\n0\r\n\r\n"
        for _ in range(1500):
            data = bytearray(base * rnd.randint(1, 3))
            for _ in range(rnd.randint(0, 8)):
                data[rnd.randrange(len(data))] = rnd.randrange(256)
            for response in (True, False):
                recording.messages(bytes(data[:rnd.randrange(len(data))]), response)
        start = time.monotonic()
        for evil in ("token" * 13000, "eyJ" * 20000, "eyJa." * 12000, "a.b@" * 15000, "a-" * 30000, '"' * 50000, "a" * 60000, "name=\"token\"" * 4000, "<token " * 9000):
            recording.redact(evil)
        self.assertLess(time.monotonic() - start, 10)

    def test_no_path_traversal(self):
        for path in ("/../app.py", "/web/../app.py", "/%2e%2e/app.py", "/ca.key", "/leaf.key", "/config.json"):
            self.assertEqual(self.req("GET", path).status, 404, path)

    def test_headers(self):
        r = self.req("GET", "/")
        self.assertIn("script-src 'self'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertNotIn("Python", r.getheader("Server"))

    def test_private_files(self):
        for name in ("ca.key", "leaf.key", "config.json"):
            mode = stat.S_IMODE(os.stat(os.path.join(TMP.name, name)).st_mode)
            self.assertEqual(mode, 0o600, name)
        os.chmod(self.key, 0o644)
        app.ensure_certs(app.cfg())
        self.assertEqual(stat.S_IMODE(os.stat(self.key).st_mode), 0o600)

    def test_only_ui_settings_are_stored(self):
        self.req("POST", "/config", {"printer_ip": "192.168.0.8", "watch_seconds": 60})
        with open(app.CFG_PATH) as f:
            self.assertEqual(set(json.load(f)), {"printer_ip", "watch_seconds"})


class Proxy(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with socket.create_server(("127.0.0.1", 0)) as s:
            cls.proxy_port = s.getsockname()[1]
        threading.Thread(target=app.proxy_loop, args=({"proxy_port": cls.proxy_port}, cls.leaf, cls.key),
                         daemon=True).start()
        wait_for(lambda: any("proxy listening" in e["text"] for e in app.EVENTS))

    def ask(self, data):
        s = socket.create_connection(("127.0.0.1", self.proxy_port), 5)
        s.sendall(data)
        return s, s.recv(200)

    def test_any_internet_host_but_no_local_address(self):
        self.assertIn("*", app.PROXY_ALLOW)
        web = socket.create_server(("127.0.0.1", 0))
        addr = web.getsockname()

        def serve():
            c, _ = web.accept()
            c.recv(500)
            c.sendall(b"HTTP/1.1 200 OK\r\n\r\nicon")
            c.close()
        threading.Thread(target=serve, daemon=True).start()
        names = {"icons.example": ["10.0.0.5", "93.184.215.14"], "router.example": ["192.168.0.1"],
                 "metadata.example": ["169.254.169.254"], "six.example": ["::1", "::ffff:127.0.0.1", "fd00::1"]}
        real_info, real_connect = socket.getaddrinfo, socket.create_connection

        def info(host, port, *a, **kw):
            if host in names:
                return [(0, 0, 0, "", (ip, port)) for ip in names[host]]
            return real_info(host, port, *a, **kw)
        mock.patch.object(app.socket, "getaddrinfo", info).start()
        mock.patch.object(app.socket, "create_connection", lambda a, *k, **kw:
                          real_connect(addr if a == ("93.184.215.14", 80) else a, *k, **kw)).start()
        s, reply = self.ask(b"GET http://icons.example/icon/dropbox_100.jpg HTTP/1.1\r\n\r\n")
        s.close()
        self.assertIn(b"icon", reply)
        for host in ("router.example", "metadata.example", "six.example", "127.0.0.1", "192.168.0.8", "[::1]",
                     "localhost", "0.0.0.0", "2130706433"):
            for req in (b"GET http://%s/ HTTP/1.1\r\n\r\n", b"CONNECT %s:443 HTTP/1.1\r\n\r\n"):
                s, reply = self.ask(req % host.encode())
                s.close()
                self.assertIn(b"403", reply, (host, req))

    def test_certificate_set_is_not_fetched(self):
        mock.patch.object(app, "BLOCK_CERTSET", "1").start()
        dial = mock.patch.object(app, "connect", side_effect=OSError("dialled out")).start()
        for path in ("/certset/certfile", "/CertSet/certfile?x=1", "/%63ertset/certfile", "/a/certset/certfile", "/certset/"):
            s, reply = self.ask(b"GET http://moi.bwc.brother.com%s HTTP/1.0\r\n\r\n" % path.encode())
            s.close()
            self.assertIn(b"404", reply, path)
        dial.assert_not_called()
        self.assertEqual(app.EVENTS[-1]["level"], "info")
        # everything else still goes out, and so does this when switched off
        self.ask(b"GET http://moi.bwc.brother.com/certset/ver HTTP/1.0\r\n\r\n")[0].close()
        self.assertTrue(wait_for(lambda: dial.call_count == 1))
        mock.patch.object(app, "BLOCK_CERTSET", "0").start()
        self.ask(b"GET http://moi.bwc.brother.com/certset/certfile HTTP/1.0\r\n\r\n")[0].close()
        self.assertTrue(wait_for(lambda: dial.call_count == 2))

    def test_new_certificate_set_starts_a_check(self):
        web = socket.create_server(("127.0.0.1", 0))
        addr = web.getsockname()

        def serve():
            for _ in range(2):
                c, _ = web.accept()
                c.recv(500)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n22")
                c.close()
        threading.Thread(target=serve, daemon=True).start()
        mock.patch.object(app, "connect", lambda *a: socket.create_connection(addr)).start()
        app.save_cfg({"printer_ip": "127.0.0.2"})
        for path, woken in ((b"ver", False), (b"certfile", True)):
            app.PRINTER["state"] = "patched"
            app.WAKE.clear()
            s, reply = self.ask(b"GET http://cu.bwc.brother.com/certset/%s HTTP/1.1\r\n\r\n" % path)
            s.close()
            self.assertIn(b"22", reply)
            self.assertEqual(app.WAKE.wait(3 if woken else 0.5), woken)
            self.assertEqual(app.PRINTER["state"], "checking" if woken else "patched")

    def test_certificate_set_is_let_through_once(self):
        version, whole = [b"22"], [True]
        web = socket.create_server(("127.0.0.1", 0))
        addr = web.getsockname()

        def serve():
            while True:
                c, _ = web.accept()
                body = version[0] if b"/ver" in c.recv(500) else b"x" * 5000
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body) + (not whole[0]), body))
                c.close()
        threading.Thread(target=serve, daemon=True).start()
        mock.patch.object(app, "connect", lambda *a: socket.create_connection(addr)).start()

        def get(name):
            s, reply = self.ask(b"GET http://cu.bwc.brother.com/certset/%s HTTP/1.1\r\n\r\n" % name)
            while s.recv(65536):
                pass
            s.close()
            time.sleep(0.1)
            return b"200" in reply[:20]
        get(b"ver")
        whole[0] = False
        self.assertTrue(get(b"certfile"))                   # cut short: does not count
        whole[0] = True
        self.assertTrue(get(b"certfile"))                   # the one that is needed
        self.assertTrue(app.GATE.restoring)
        self.assertFalse(get(b"certfile"))
        app.GATE.refused()                                  # expected until it is patched again
        app.GATE.checked(was_missing=True)                  # patched because of the download
        self.assertTrue(app.GATE.restoring)                 # one more look is needed
        self.assertFalse(get(b"certfile"))
        app.GATE.checked(was_missing=False)
        self.assertFalse(get(b"certfile"))
        self.assertTrue(get(b"ver"))                        # the version check always works
        app.GATE.checked(was_missing=True)                  # now it was lost: the printer was off
        self.assertTrue(get(b"certfile"))
        self.assertFalse(get(b"certfile"))
        app.GATE.checked(was_missing=True)
        app.GATE.checked(was_missing=False)
        app.GATE.refused()                                  # patched, but the printer does not agree
        self.assertTrue(get(b"certfile"))
        app.GATE.checked(was_missing=True)
        self.assertFalse(get(b"certfile"))
        version[0] = b"23"                                  # Brother has a newer set
        get(b"ver")
        self.assertTrue(get(b"certfile"))
        self.assertFalse(get(b"certfile"))

    def test_connection_is_held_until_the_certificate_is_back(self):
        """Download and next connection come within a second, on a download connection left open."""
        web = socket.create_server(("127.0.0.1", 0))
        addr = web.getsockname()
        held = []

        def serve():
            c, _ = web.accept()
            c.recv(500)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + b"x" * 5000)
            held.append(c)                                      # stays open
        threading.Thread(target=serve, daemon=True).start()
        mock.patch.object(app, "connect", lambda *a: socket.create_connection(addr)).start()
        app.save_cfg({"printer_ip": "127.0.0.2"})
        app.PRINTER.update(state="patched")
        app.WAKE.clear()
        s, _ = self.ask(b"GET http://cu.bwc.brother.com/certset/certfile HTTP/1.1\r\n\r\n")
        self.assertTrue(app.WAKE.wait(2))                       # noticed although nothing was closed
        tls = socket.create_connection(("127.0.0.1", self.proxy_port), 5)
        tls.sendall(b"CONNECT moi.bwc.brother.com:443 HTTP/1.1\r\n\r\n")
        tls.settimeout(0.7)
        with self.assertRaises(TimeoutError):
            tls.recv(100)
        app.GATE.checked(was_missing=True)
        app.GATE.checked(was_missing=False)
        tls.settimeout(5)
        self.assertIn(b"200", tls.recv(100))
        # a printer that cannot be patched is not kept waiting
        app.GATE.downloaded()
        app.PRINTER["state"] = "failed"
        s2, reply = self.ask(b"CONNECT moi.bwc.brother.com:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"200", reply)
        for x in (s, s2, tls, *held):
            x.close()

    def test_restricted_to_listed_hosts(self):
        mock.patch.object(app, "PROXY_ALLOW", ["brother.com"]).start()
        for target in ("evil.example:443", "127.0.0.1:443", "169.254.169.254:443", "notbrother.com:443",
                       "brother.com.evil.example:443", "moi.bwc.brother.com:22", "[::1]:443", "x:y"):
            s, reply = self.ask(b"CONNECT %s HTTP/1.1\r\n\r\n" % target.encode())
            s.close()
            self.assertIn(b"403", reply, target)
        for url in ("http://169.254.169.254/latest", "http://brother.com:8088/", "http://brother.com@evil.example/"):
            s, reply = self.ask(b"GET %s HTTP/1.1\r\n\r\n" % url.encode())
            s.close()
            self.assertIn(b"403", reply, url)

    def test_browser_on_proxy_port_is_pointed_to_the_ui(self):
        s, reply = self.ask(b"GET / HTTP/1.1\r\n\r\n")
        s.close()
        self.assertIn(b"web UI is on port 8088", reply)

    def test_log_is_one_plain_line(self):
        s, _ = self.ask(b"GET http://x/<img/onerror=alert(1)>\x1b[2J\x07" + b"A" * 3000 + b" HTTP/1.1\r\n\r\n")
        s.close()
        text = app.EVENTS[-1]["text"]
        self.assertLess(len(text), 310)
        self.assertTrue(text.isprintable())

    def test_tls10_relay_and_no_anonymous_ciphers(self):
        """Printer side TLS 1.0, upstream modern TLS, bytes both ways."""
        up_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        up_ctx.load_cert_chain(self.leaf, self.key)
        upstream = socket.create_server(("127.0.0.1", 0))

        def serve():
            while True:
                c, _ = upstream.accept()
                threading.Thread(target=answer, args=(c,), daemon=True).start()

        def answer(c):
            try:
                with up_ctx.wrap_socket(c, server_side=True) as t:
                    t.sendall(b"HTTP/1.1 200 OK\r\n\r\necho:" + t.recv(100))
            except OSError:
                pass
        threading.Thread(target=serve, daemon=True).start()
        connect = socket.create_connection
        addr = upstream.getsockname()

        def route(a, *args, **kw):
            return connect(addr if a[0].endswith("brother.com") else a, *args, **kw)
        mock.patch.object(app.socket, "create_connection", route).start()
        trust = ssl.create_default_context(cafile=self.ca)
        trust.check_hostname = False                # the stand-in answers for every name
        trust.verify_flags &= ~ssl.VERIFY_X509_STRICT     # the stand-in upstream uses our own CA
        mock.patch.object(app.ssl, "create_default_context", lambda: trust).start()

        def client(ciphers, host="moi.bwc.brother.com", trust_ca=True):
            s, reply = self.ask(b"CONNECT %s:443 HTTP/1.1\r\n\r\n" % host.encode())
            self.assertIn(b"200", reply)
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            if trust_ca:
                c.load_verify_locations(self.ca)
            c.set_ciphers(ciphers)
            c.minimum_version = c.maximum_version = ssl.TLSVersion.TLSv1
            return c.wrap_socket(s, server_hostname=host)
        app.RECORDER.start()
        with client("ALL:@SECLEVEL=0") as t:
            self.assertTrue(wait_for(lambda: app.PRINTER_BUSY.open == 1))
            t.sendall(b"hello")
            self.assertEqual(t.recv(100), b"HTTP/1.1 200 OK\r\n\r\necho:hello")
            self.assertEqual(t.recv(100), b"")          # closed promptly, not leaked
        summary = "moi.bwc.brother.com: 5 B sent, 29 B received, first answer HTTP 200"
        self.assertTrue(wait_for(lambda: summary in [e["text"] for e in app.EVENTS]), app.EVENTS[-3:])
        self.assertTrue(app.LINK["ok"])
        self.assertTrue(wait_for(lambda: app.PRINTER_BUSY.open == 0))
        kept, = app.RECORDER.snapshot()
        app.RECORDER.stop()
        self.assertEqual((kept["url"], kept["bytes_up"]), ("https://moi.bwc.brother.com", b"hello"))
        self.assertTrue(kept["bytes_down"].endswith(b"echo:hello"))
        self.assertEqual((app.LINK["printer_tls"], app.LINK["upstream_tls"]), ("TLSv1", "TLSv1.3"))
        with self.assertRaises(ssl.SSLError):
            client("aNULL:@SECLEVEL=0")
        # other hosts get a certificate in their own name; the client checks it
        before = sorted(os.listdir(TMP.name))
        for host in ("upload.brother.com", "x" * 60 + ".brother.com", "UPLOAD.brother.com"):
            client("ALL:@SECLEVEL=0", host).close()
        self.assertEqual(before, sorted(os.listdir(TMP.name)))
        # checking the name only after the handshake, as the printer may do, is noticed too
        def logged(part, times=1):
            return wait_for(lambda: sum(part in e["text"] for e in app.EVENTS) >= times, 5)
        self.assertTrue(logged("without asking", 3))
        # a refused certificate is logged with its host and triggers a new check
        app.PRINTER.update(state="patched", checked_at=time.time() - 60)
        app.WAKE.clear()
        with self.assertRaises(ssl.SSLError):
            client("ALL:@SECLEVEL=0", "scan.brother.com", trust_ca=False)
        self.assertTrue(app.WAKE.wait(5))
        self.assertTrue(logged("refused the secure connection for scan.brother.com"))

    def test_large_transfers_both_ways_at_once(self):
        """Scans are megabytes, sent while the other direction may also be busy."""
        size = 3_000_000
        sent, answer = os.urandom(size), os.urandom(size)
        up_ctx = app.tls_context(self.leaf, self.key)
        trust = ssl.create_default_context(cafile=self.ca)
        trust.check_hostname = False
        trust.verify_flags &= ~ssl.VERIFY_X509_STRICT

        def pair(ctx_server, ctx_client, version):
            srv = socket.create_server(("127.0.0.1", 0))
            got = []
            t = threading.Thread(target=lambda: got.append(ctx_server.wrap_socket(srv.accept()[0], server_side=True)))
            t.start()
            c = ctx_client.wrap_socket(socket.create_connection(srv.getsockname(), 20))
            t.join()
            srv.close()
            self.assertEqual(c.version(), version)
            got[0].settimeout(20)
            return got[0], c

        def read(s, n):
            out = bytearray()
            while len(out) < n and (d := s.recv(65536)):
                out += d
            return bytes(out)

        def once():
            old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            old.check_hostname, old.verify_mode = False, ssl.CERT_NONE
            old.set_ciphers("ALL:@SECLEVEL=0")
            old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1
            bridge_in, printer = pair(up_ctx, old, "TLSv1")
            server, bridge_out = pair(up_ctx, trust, "TLSv1.3")
            result, tally = {}, app.Tally(None)
            work = [lambda: result.update(total=app.relay(bridge_in, bridge_out, tally) or tally.total),
                    lambda: result.update(server=read(server, size))]

            def serve():
                server_out = memoryview(answer)
                for i in range(0, size, 50_000):
                    server.sendall(server_out[i:i + 50_000])
            # the endpoints are driven half-duplex per thread; only the relay is under test
            threads = [threading.Thread(target=w) for w in work]
            for t in threads:
                t.start()
            printer.sendall(sent)
            threads[1].join(20)
            s = threading.Thread(target=serve)
            s.start()
            back = read(printer, size)
            s.join(20)
            server.close()
            threads[0].join(20)
            printer.close()
            return result["server"] == sent, back == answer, result["total"]["bytes_up"], result["total"]["bytes_down"]
        for _ in range(4):
            self.assertEqual(once(), (True, True, size, size))

    def test_plain_relay_with_both_sides_talking(self):
        size = 4_000_000
        a, b = socket.socketpair()
        c, d = socket.socketpair()
        done = {}
        relay = threading.Thread(target=lambda: app.relay(b, c, app.Tally(None)))
        relay.start()
        left, right = os.urandom(size), os.urandom(size)

        def read(s, key):
            out = bytearray()
            while len(out) < size and (x := s.recv(65536)):
                out += x
            done[key] = bytes(out)
        threads = [threading.Thread(target=f, args=v) for f, v in (
            (a.sendall, (left,)), (d.sendall, (right,)), (read, (a, "a")), (read, (d, "d")))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
        d.close()
        relay.join(5)
        self.assertFalse(relay.is_alive())
        self.assertTrue(done["a"] == right and done["d"] == left)

    def test_connection_slots_are_returned(self):
        free = lambda: app.CONN_SLOTS._value  # noqa: E731
        self.assertTrue(wait_for(lambda: free() == app.MAX_CONNS))
        socks = [socket.create_connection(("127.0.0.1", self.proxy_port)) for _ in range(app.MAX_CONNS)]
        self.assertTrue(wait_for(lambda: free() == 0))
        extra = socket.create_connection(("127.0.0.1", self.proxy_port), 5)
        self.assertEqual(extra.recv(1), b"")
        for s in socks + [extra]:
            s.close()
        self.assertTrue(wait_for(lambda: free() == app.MAX_CONNS))


if __name__ == "__main__":
    unittest.main()
