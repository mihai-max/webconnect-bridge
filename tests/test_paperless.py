"""The whole Paperless path: printer, bridge, and stand-ins for Brother and Paperless."""
import html
import io
import json
import os
import re
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from pypdf import PdfReader, PdfWriter

import test_bridge as t

app, paperless = t.app, t.app.paperless
TOKEN = "0123456789abcdef0123456789abcdef01234567"
ACCOUNT = "params=dbMibKey%3AaBc-1_x%3Ay2"
MENU = ('<?xml version="1.0"?>\r\n<SerioCommands version="1.1"><DisplayForm><Script><![CDATA[<UiScreen><Operations>'
        '<Op type="Submit" action="/service/list/submit/?%s" /></Operations><IoScreen><IoObject>'
        '<Title>Select Service</Title><Selection id="service"\r\n\t display="Top"\r\n multiple="false">'
        '<Item value="dropbox"><Label>Dropbox</Label></Item></Selection></IoObject></IoScreen></UiScreen>]]>'
        '</Script></DisplayForm></SerioCommands>' % ACCOUNT).encode()
OTHER = b'<?xml version="1.0"?><SerioCommands><DisplayForm>Other \xc3\xa9</DisplayForm></SerioCommands>'


class Server(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def answer(self, body, ctype="application/json", code=200, **headers):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Brother(Server):
    seen = []
    hang_up = False

    def do_POST(self):
        type(self).seen.append((self.path, self.body(), self.headers.get("Expect")))
        if self.path.startswith("/CloudProcessor/"):
            return self.answer(b'{"errorCode":"00"}')
        body = MENU if self.path.startswith(("/start/judge/", "/service/list/backindex/")) else OTHER
        self.send_response(200)
        self.send_header("Content-Type", "text/xml;charset=UTF-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Set-Cookie", "a=1")
        self.end_headers()
        for i in range(0, len(body), 100):
            part = body[i:i + 100]
            self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
        self.wfile.write(b"0\r\n\r\n")
        self.close_connection = self.hang_up
    do_GET = do_POST


class PaperlessServer(Server):
    documents = []
    fail = 0
    names = None            # like PAPERLESS_ALLOWED_HOSTS: other names get Django's bare 400
    message = b"{}"

    def refused(self):
        if self.names is None or self.headers.get("Host") in self.names:
            return False
        self.answer(b"<h1>Bad Request (400)</h1>", "text/html", 400)
        return True

    def do_GET(self):
        if self.refused():
            return None
        if self.headers.get("Authorization") != "Token " + TOKEN:
            return self.answer(b"{}", code=401)
        self.answer(b'{"count": 3}')

    def do_POST(self):
        body = self.body()
        if self.refused():
            return None
        if self.headers.get("Authorization") != "Token " + TOKEN:
            return self.answer(b"{}", code=401)
        if self.fail:
            return self.answer(self.message, code=self.fail, Location="http://elsewhere.example/")
        m = re.search(rb'name="document"; filename="([^"]+)"\r\nContent-Type: application/pdf\r\n\r\n(.*)\r\n--[0-9a-f]+--\r\n$',
                      body, re.S)
        type(self).documents.append((self.path, m[1].decode(), m[2]))
        self.answer(b'"task-id"')


class Printer:
    """Does what the XML tells it to, over TLS 1.0, like the recorded DCP-9022CDW."""

    def __init__(self, test):
        self.test, self.s = test, None

    def connect(self, host):
        s = socket.create_connection(("127.0.0.1", self.test.proxy_port), 10)
        s.sendall(b"CONNECT %s:443 HTTP/1.1\r\n\r\n" % host.encode())
        s.recv(200)
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.load_verify_locations(self.test.ca)
        c.set_ciphers("ALL:@SECLEVEL=0")
        c.minimum_version = c.maximum_version = ssl.TLSVersion.TLSv1
        return c.wrap_socket(s, server_hostname=host)

    def read(self, s):
        data = b""
        while b"\r\n\r\n" not in data:
            d = s.recv(1)
            if not d:
                raise ConnectionError("closed")
            data += d
        n = int(re.search(rb"Content-Length: (\d+)", data)[1])
        body = b""
        while len(body) < n:
            body += s.recv(n - len(body))
        return data, body

    def menu(self, path, xml=None):
        """One request on the kept-open menu connection; returns the unescaped answer."""
        if self.s is None:
            self.s = self.connect(paperless.MENU_HOST)
            self.test.addCleanup(self.s.close)
        if xml is None:
            self.s.sendall(b"GET %s HTTP/1.1\r\nHost: x\r\n\r\n" % path.encode())
        else:
            body = b'--B\r\nContent-Disposition: form-data; name="xml"\r\n\r\n%s\r\n--B--\r\n' % xml.encode()
            self.s.sendall(b"POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s" % (path.encode(), len(body), body))
        return self.read(self.s)[1].decode()

    def values(self, **values):
        return "<SerioEvent><UserInput><UserInputValues>%s</UserInputValues></UserInput></SerioEvent>" % "".join(
            "<KeyValueData><Key>%s</Key><Value>%s</Value></KeyValueData>" % kv for kv in values.items())

    def scan(self, pdf, pages="one", **settings):
        """From the menu to the last screen; returns that screen."""
        self.menu("/start/judge/", "<x/>")
        self.question = self.menu("/service/list/submit/?" + ACCOUNT, self.values(service="paperless"))
        form = self.menu(link(self.question, r'type="Submit" action="([^"]+)"'), self.values(pages=pages))
        self.form = form
        ask = self.menu(link(form, r'type="Submit" action="([^"]+)"'), self.values(**settings))
        self.job = self.menu(link(ask, "<JobFinAckUrl>(.*?)<"),
                             "<Key>%s</Key><HexValue>07ea0c190c220000</HexValue>" % paperless.SYSTEM_DATE)
        go = self.menu(link(self.job, "<FileInfoAckUrl>(.*?)<"), "<FileSize>%d</FileSize>" % len(pdf))
        body = html.unescape(re.search("<Template>(.*?)</Template>", go, re.S)[1]).encode().replace(b"___FILE_DATA___", pdf)
        self.test.assertEqual(len(body), int(link(go, "<ContentLength>(.*?)<")))
        url = link(go, "<DestUrl>https://(.*?)<")
        host, _, path = url.partition("/")
        with self.connect(host) as up:
            up.sendall(("POST /%s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nExpect: 100-continue\r\nContent-Type: %s\r\n\r\n" % (
                path, host, len(body), link(go, "<HeaderValue>(.*?)<"))).encode())
            self.test.assertEqual(up.recv(25), b"HTTP/1.1 100 Continue\r\n\r\n")
            up.sendall(body)
            self.test.assertIn(b"200", self.read(up)[0])
        self.menu(link(self.job, "<EachUloadAckUrl>(.*?)<"), "<x/>")
        return self.menu(link(self.job, "<JobFinAckUrl>(.*?)<"), "<x/>")


def link(xml, pattern):
    return html.unescape(re.search(pattern, xml, re.S)[1])


class ScanToPaperless(t.Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with socket.create_server(("127.0.0.1", 0)) as s:
            cls.proxy_port = s.getsockname()[1]
        threading.Thread(target=app.proxy_loop, args=({"proxy_port": cls.proxy_port}, cls.leaf, cls.key),
                         daemon=True).start()
        t.wait_for(lambda: any("proxy listening on :%d" % cls.proxy_port in e["text"] for e in app.EVENTS))
        cls.brother = ThreadingHTTPServer(("127.0.0.1", 0), Brother)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.leaf, cls.key)
        cls.brother.socket = ctx.wrap_socket(cls.brother.socket, server_side=True, do_handshake_on_connect=False)
        cls.paper = ThreadingHTTPServer(("127.0.0.1", 0), PaperlessServer)
        for s in (cls.brother, cls.paper):
            s.daemon_threads = True
            threading.Thread(target=s.serve_forever, daemon=True).start()
        cls.url = "http://127.0.0.1:%d" % cls.paper.server_address[1]

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        for s in (cls.brother, cls.paper):
            s.shutdown()
            s.server_close()

    def setUp(self):
        super().setUp()
        Brother.seen, Brother.hang_up, PaperlessServer.documents, PaperlessServer.fail = [], False, [], 0
        PaperlessServer.names = None
        trust = ssl.create_default_context(cafile=self.ca)
        trust.check_hostname = False
        trust.verify_flags &= ~ssl.VERIFY_X509_STRICT
        mock.patch.object(app.ssl, "create_default_context", lambda: trust).start()
        self.dials = []

        def connect(addresses, port):
            self.dials.append(addresses)
            return socket.create_connection(self.brother.server_address, 10)
        mock.patch.object(app, "connect", connect).start()
        self.addCleanup(app.save_cfg, {"paperless_url": "", "paperless_token": ""})
        app.save_cfg({"paperless_url": self.url, "paperless_token": TOKEN})

    def test_scan_reaches_paperless_and_not_brother(self):
        pdf = b"%PDF-1.3\r\n" + os.urandom(2_000_000) + b"\r\n\r\n--x\r\n%%EOF\r\n"
        p = Printer(self)
        end = p.scan(pdf, scanColor="Gray", scanResolution="600", scanGlassSize="Letter", scanJpgQuality="bad<")
        self.assertIn("Sent to Paperless.", end)
        self.assertEqual(PaperlessServer.documents, [("/api/documents/post_document/", "scan-20261225-123400.pdf", pdf)])
        for part in ("<ColorMode>Gray<", "<Resolution>600<", "<DocSize>Letter<", "<JpgQuality>Normal<", "<UlFileType>PDF<"):
            self.assertIn(part, p.job)
        self.assertEqual([path for path, *_ in Brother.seen], ["/start/judge/"])
        self.assertEqual(len(self.dials), 1)
        # OK on the last screen leads back to Brother's menu, with the button still in it
        self.assertIn('value="paperless"', p.menu(link(end, 'type="Submit" action="([^"]+)"')))
        self.assertTrue(Brother.seen[-1][0].endswith(ACCOUNT))

    def document(self, count):
        w = PdfWriter()
        for i in range(count):
            w.add_blank_page(200 + i, 300)
        f = io.BytesIO()
        w.write(f)
        return f.getvalue()

    def sent(self):
        """Names of the documents that arrived, with the widths of their pages."""
        return [(name, [int(p.mediabox.width) for p in PdfReader(io.BytesIO(data)).pages])
                for _, name, data in PaperlessServer.documents]

    def test_pages_as_separate_documents(self):
        p = Printer(self)
        self.assertIn("Sent to Paperless as 3 documents.", p.scan(self.document(3), pages="separate"))
        self.assertIn("One document per page", p.question)
        self.assertEqual(self.sent(), [("scan-20261225-123400-page-0%d.pdf" % (i + 1), [200 + i]) for i in range(3)])

    def test_pages_as_one_document(self):
        for pages in ("one", "odd<"):
            PaperlessServer.documents = []
            self.assertIn("Sent to Paperless.", Printer(self).scan(self.document(3), pages=pages))
            self.assertEqual(self.sent(), [("scan-20261225-123400.pdf", [200, 201, 202])])

    def test_one_page_is_not_split(self):
        pdf = self.document(1)
        self.assertIn("Sent to Paperless.", Printer(self).scan(pdf, pages="separate"))
        self.assertEqual([d[1:] for d in PaperlessServer.documents], [("scan-20261225-123400.pdf", pdf)])

    def test_unreadable_pdf_is_sent_whole(self):
        self.assertIn("could not be separated", Printer(self).scan(b"%PDF-1.3 broken", pages="separate"))
        self.assertEqual([d[2] for d in PaperlessServer.documents], [b"%PDF-1.3 broken"])

    def test_failure_halfway_says_how_much_arrived(self):
        real = paperless.send_document

        def send(url, token, f, start, size, name):
            if name.endswith("page-03.pdf"):
                raise paperless.PaperlessError("Paperless does not answer.")
            real(url, token, f, start, size, name)
        mock.patch.object(paperless, "send_document", send).start()
        end = Printer(self).scan(self.document(4), pages="separate")
        self.assertIn("Not sent", end)
        self.assertIn("Only the first 2 pages were sent.", end)

    def test_back_from_the_settings_returns_to_the_question(self):
        p = Printer(self)
        p.scan(self.document(1))
        self.assertEqual(p.menu(link(p.form, r'type="Back" action="([^"]+)"')), p.question)
        self.assertIn('value="dropbox"', p.menu(link(p.question, r'type="Back" action="([^"]+)"')))

    def test_no_question_without_the_pdf_library(self):
        mock.patch.object(paperless, "PdfReader", None).start()
        p = Printer(self)
        self.assertIn("Scan Type", p.menu("/service/list/submit/?" + ACCOUNT, p.values(service="paperless")))

    def test_menu_and_other_services(self):
        p = Printer(self)
        menu = p.menu("/start/judge/", "<x/>")
        self.assertEqual(menu.replace(paperless.menu_button().decode(), ""), MENU.decode())
        self.assertLess(menu.index('value="paperless"'), menu.index('value="dropbox"'))
        self.assertEqual(p.menu("/service/list/submit/?a=1", p.values(service="dropbox")), OTHER.decode())
        self.assertIn(b"<Value>dropbox</Value>", Brother.seen[-1][1])
        self.assertEqual(p.menu("/account/x/"), OTHER.decode())
        # uploads for other services still go to Brother
        with p.connect(paperless.UPLOAD_HOST) as up:
            up.sendall(b"POST /CloudProcessor/upload/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello")
            self.assertIn(b"200", p.read(up)[0])
        self.assertEqual(Brother.seen[-1][:2], ("/CloudProcessor/upload/", b"hello"))
        self.assertEqual(PaperlessServer.documents, [])

    def test_server_that_hangs_up_between_requests(self):
        Brother.hang_up = True
        p = Printer(self)
        for _ in range(3):
            self.assertIn("paperless", p.menu("/start/judge/", "<x/>"))
            t.time.sleep(0.1)
        self.assertEqual(len(self.dials), 3)

    def test_button_is_absent_until_configured(self):
        Brother.hang_up = True      # otherwise the relay waits 30 s for more after the client left
        app.save_cfg({"paperless_url": "", "paperless_token": ""})
        p = Printer(self)
        s = p.connect(paperless.MENU_HOST)
        s.sendall(b"POST /start/judge/ HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
        data = b""
        while b"0\r\n\r\n" not in data:
            data += s.recv(4096)
        s.close()
        self.assertNotIn(b"paperless", data)

    def test_failures_are_shown_on_the_printer(self):
        for code, message in ((500, "error 500"), (403, "refused the token"), (302, "redirects")):
            PaperlessServer.fail = code
            end = Printer(self).scan(b"%PDF-1.3 x")
            self.assertIn("Not sent", end)
            self.assertIn(message, end)
        PaperlessServer.fail = 0
        app.save_cfg({"paperless_url": "http://127.0.0.1:1"})
        self.assertIn("does not answer", Printer(self).scan(b"%PDF-1.3 x"))
        p = Printer(self)
        self.assertIn("expired", p.menu("/paperless/scan/?job=nope", "<x/>"))

    def test_paperless_that_only_knows_other_names(self):
        PaperlessServer.names = ["docs.example", "localhost"]
        paperless.test(self.url, TOKEN)
        pdf = b"%PDF-1.3 " + os.urandom(200_000)
        self.assertIn("Sent to Paperless.", Printer(self).scan(pdf))
        self.assertEqual([d[2] for d in PaperlessServer.documents], [pdf])
        with self.assertRaisesRegex(paperless.PaperlessError, "refused the token"):
            paperless.test(self.url, "wrongwrong")
        PaperlessServer.names = ["docs.example"]
        with self.assertRaisesRegex(paperless.PaperlessError, "PAPERLESS_ALLOWED_HOSTS"):
            paperless.test(self.url, TOKEN)

    def test_reason_for_a_refused_document_is_shown(self):
        PaperlessServer.fail = 400
        with mock.patch.object(PaperlessServer, "message", b'{"document": ["File type not supported"]}'):
            self.assertIn("error 400: File type not supported", Printer(self).scan(b"%PDF-1.3 x"))

    def test_upload_needs_a_running_job(self):
        with Printer(self).connect(paperless.UPLOAD_HOST) as up:
            up.sendall(b"POST /paperless/upload/?job=nope HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc")
            self.assertIn(b"404", Printer(self).read(up)[0])
        self.assertEqual(PaperlessServer.documents, [])

    def test_bad_lengths_end_the_connection(self):
        for length in (b"-5", b"x", b"99999999999999999999"):
            with Printer(self).connect(paperless.MENU_HOST) as s:
                s.settimeout(5)
                s.sendall(b"POST /start/judge/ HTTP/1.1\r\nContent-Length: %s\r\n\r\n" % length)
                self.assertEqual(s.recv(100), b"", length)
        self.assertEqual(Brother.seen, [])

    def test_values_are_escaped(self):
        menu = paperless.Menu(lambda: ("http://x", TOKEN), app.note)
        for target in ('/service/list/submit/?params=dbMibKey"/><evil>', "/service/list/submit/?params=dbMibKey]]><evil>"):
            xml = menu.answer(target, b"<Key>service</Key><Value>paperless</Value>")
            self.assertNotIn(b"<evil>", xml)
            self.assertEqual(xml.count(b"]]>"), 1)

    def test_icon_is_served_locally(self):
        s = socket.create_connection(("127.0.0.1", self.proxy_port), 5)
        s.sendall(b"GET http://%s%s HTTP/1.1\r\n\r\n" % (paperless.MENU_HOST.encode(), paperless.ICON_PATH.encode()))
        head, body = Printer(self).read(s)
        s.close()
        self.assertIn(b"image/jpeg", head)
        self.assertTrue(body.startswith(b"\xff\xd8"))
        self.assertEqual(self.dials, [])

    def test_settings(self):
        app.save_cfg({"paperless_url": "", "paperless_token": ""})

        def save(url, token=""):
            r = self.req("POST", "/paperless", {"url": url, "token": token})
            return r.status, json.loads(r.body).get("error", "")
        self.assertIn("token", save(self.url)[1])
        self.assertIn("refused", save(self.url, "wrongwrong")[1])
        self.assertIn("not Paperless", save("http://127.0.0.1:%d" % self.port, TOKEN)[1])
        self.assertIn("does not answer", save("http://127.0.0.1:1", TOKEN)[1])
        for bad in ("ftp://x", "x", "http://", "http://u:p@x/", "http://x/?a", "http://x\r\ny", "http://x:99999"):
            self.assertIn("Enter an address", save(bad, TOKEN)[1], bad)
        self.assertIn("token", save(self.url, "a b\r\nX: y")[1])
        self.assertFalse(app.PAPERLESS.enabled())
        self.assertEqual(save(self.url + "/", TOKEN), (200, ""))
        self.assertEqual(app.paperless_settings(), (self.url, TOKEN))
        self.assertEqual(save(self.url)[0], 200)                    # keeps the saved token
        # the saved token never goes to a different address, and is never shown
        self.assertIn("for this address", save("http://127.0.0.1:%d/other" % self.port)[1])
        for path in ("/status.json", "/recording.txt", "/telnet.log"):
            self.assertNotIn(TOKEN.encode(), self.req("GET", path).body)
        self.assertEqual(save(""), (200, ""))
        self.assertFalse(app.PAPERLESS.enabled())
