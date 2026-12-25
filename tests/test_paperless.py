"""The whole Paperless path: printer, bridge, and stand-ins for Brother and Paperless."""
import html
import io
import json
import os
import re
import shutil
import socket
import ssl
import threading
import unittest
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
    titles = []
    owners = []
    fail = 0
    names = None            # like PAPERLESS_ALLOWED_HOSTS: other names get Django's bare 400
    message = b"{}"

    def refused(self):
        if self.names is None or self.headers.get("Host") in self.names:
            return False
        self.answer(b"<h1>Bad Request (400)</h1>", "text/html", 400)
        return True

    people = {}             # token: (login, first name); a login of None may not read its own name

    def do_GET(self):
        if self.refused():
            return None
        token = self.headers.get("Authorization", "").removeprefix("Token ")
        if token in self.people:
            login, first = self.people[token]
            if self.path != "/api/ui_settings/":
                return self.answer(b'{"count": 3}')
            if login is None:
                return self.answer(b"{}", code=403)
            return self.answer(json.dumps({"user": {"username": login, "first_name": first}}).encode())
        if self.headers.get("Authorization") != "Token " + TOKEN:
            return self.answer(b"{}", code=401)
        self.answer(b'{"count": 3}')

    def do_POST(self):
        body = self.body()
        if self.refused():
            return None
        token = self.headers.get("Authorization", "").removeprefix("Token ")
        if token != TOKEN and token not in self.people:
            return self.answer(b"{}", code=401)
        type(self).owners.append(token)
        if self.fail:
            return self.answer(self.message, code=self.fail, Location="http://elsewhere.example/")
        m = re.search(rb'name="title"\r\n\r\n(.*?)\r\n--', body[:2000], re.S)
        type(self).titles.append(m[1].decode() if m else None)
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

    def follow(self, xml):
        """Read values and come back for as long as the bridge asks for it."""
        while "<ReadDb>" in xml:
            xml = self.menu(link(xml, "<JobFinAckUrl>(.*?)<"),
                            "<Key>%s</Key><HexValue>07ea0c190c220000</HexValue>" % link(xml, "<Key>(.*?)<"))
        return xml

    def start(self, pages="one", **settings):
        """From the menu to the point where the scanner starts."""
        self.menu("/start/judge/", "<x/>")
        self.question = self.menu("/service/list/submit/?" + ACCOUNT, self.values(service="paperless"))
        self.form = self.menu(link(self.question, r'type="Submit" action="([^"]+)"'), self.values(pages=pages))
        self.job = self.follow(self.menu(link(self.form, r'type="Submit" action="([^"]+)"'), self.values(**settings)))

    def run(self, pdf, code="1"):
        """One run of the scanner; returns the screen after it."""
        if pdf is not None:
            self.upload(pdf)
        return self.follow(self.menu(link(self.job, "<JobFinAckUrl>(.*?)<"),
                                     "<JobDone><ErrorInfo>%s</ErrorInfo><ExecutableErr>false</ExecutableErr></JobDone>" % code))

    def upload(self, pdf):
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

    def choose(self, screen, choice):
        """Answer the question after a scan; "more" and "backs" go on to the next scan."""
        self.test.assertIn('value="%s"' % choice, screen)
        screen = self.follow(self.menu(link(screen, r'type="Submit" action="([^"]+)"'), self.values(choice=choice)))
        if choice in ("more", "backs"):
            self.hint = screen
            self.job = self.follow(self.menu(link(screen, r'type="Submit" action="([^"]+)"')))
        return screen

    def scan(self, pdf, pages="one", **settings):
        """One scan, sent right away; returns the last screen."""
        self.start(pages, **settings)
        end = self.run(pdf)
        return self.choose(end, "send") if 'id="choice"' in end else end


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
        PaperlessServer.names, PaperlessServer.titles = None, []
        PaperlessServer.owners, PaperlessServer.people = [], {}
        # reading text is slow and tested on its own below
        self.turns = {}
        mock.patch.object(app.paperless.documents, "turn_of", lambda data, i: self.turns.get(self.width(data, i), 0)).start()
        trust = ssl.create_default_context(cafile=self.ca)
        trust.check_hostname = False
        trust.verify_flags &= ~ssl.VERIFY_X509_STRICT
        real = ssl.create_default_context
        mock.patch.object(app.ssl, "create_default_context", lambda *a, **k: real(*a, **k) if a or k else trust).start()
        self.dials = []

        def connect(addresses, port):
            self.dials.append(addresses)
            return socket.create_connection(self.brother.server_address, 10)
        mock.patch.object(app, "connect", connect).start()
        self.addCleanup(app.save_cfg, {"paperless_url": "", "paperless_token": "", "paperless_people": []})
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

    def document(self, count, first=200, step=1):
        """A PDF whose pages can be told apart by their width."""
        w = PdfWriter()
        for i in range(count):
            w.add_blank_page(first + i * step, 300)
        f = io.BytesIO()
        w.write(f)
        return f.getvalue()

    def sent(self):
        """Names of the documents that arrived, with the widths of their pages."""
        return [(name, [int(p.mediabox.width) for p in PdfReader(io.BytesIO(data)).pages])
                for _, name, data in PaperlessServer.documents]

    @staticmethod
    def width(data, i):
        return int(PdfReader(io.BytesIO(data)).pages[i].mediabox.width)

    def test_pages_as_separate_documents(self):
        p = Printer(self)
        self.assertIn("Sent to Paperless as 3 documents.", p.scan(self.document(3), pages="separate"))
        self.assertIn("One document per page", p.question)
        self.assertEqual(self.sent(), [("scan-20261225-123400-0%d.pdf" % (i + 1), [200 + i]) for i in range(3)])

    def test_pages_as_one_document(self):
        for pages in ("one", "odd<"):
            PaperlessServer.documents = []
            self.assertIn("Sent to Paperless.", Printer(self).scan(self.document(3), pages=pages))
            self.assertEqual(self.sent(), [("scan-20261225-123400.pdf", [200, 201, 202])])

    def test_untouched_when_there_is_nothing_to_change(self):
        for pages, count in (("separate", 1), ("one", 3)):
            PaperlessServer.documents = []
            pdf = self.document(count)
            Printer(self).scan(pdf, pages=pages)
            self.assertEqual([d[1:] for d in PaperlessServer.documents], [("scan-20261225-123400.pdf", pdf)])

    def test_nothing_is_sent_before_the_answer(self):
        p = Printer(self)
        p.start()
        end = p.run(self.document(2))
        self.assertIn("2 pages scanned", end)
        self.assertEqual(PaperlessServer.documents, [])
        self.assertIn("Sent to Paperless.", p.choose(end, "send"))
        self.assertEqual(len(PaperlessServer.documents), 1)

    def test_more_pages_and_back_sides(self):
        p = Printer(self)
        p.start()
        end = p.choose(p.run(self.document(3)), "backs")                # fronts 200, 201, 202
        self.assertIn("Turn the whole stack over", p.hint)
        end = p.run(self.document(3, 303, -1))                          # backs come out last first
        self.assertIn("6 pages scanned", end)
        self.assertNotIn('value="backs"', end)
        p.choose(end, "more")
        end = p.run(self.document(1, 400))
        self.assertIn("7 pages scanned", end)
        self.assertIn('value="backs"', end)                             # possible for the new pages
        p.choose(end, "send")
        self.assertEqual(self.sent(), [("scan-20261225-123400.pdf", [200, 301, 201, 302, 202, 303, 400])])

    def test_back_sides_that_do_not_match_are_not_mixed_in(self):
        p = Printer(self)
        p.start()
        p.choose(p.run(self.document(3)), "backs")
        end = p.run(self.document(2, 300))
        self.assertIn("3 fronts but 2 backs: not added", end)
        p.choose(end, "backs")                                          # try again
        p.choose(p.run(self.document(3, 303, -1)), "send")
        self.assertEqual(self.sent()[0][1], [200, 301, 201, 302, 202, 303])

    def test_discard(self):
        p = Printer(self)
        p.start()
        self.assertIn("Nothing was sent.", p.choose(p.run(self.document(1)), "discard"))
        t.time.sleep(0.3)
        self.assertEqual(PaperlessServer.documents, [])

    def test_changing_ones_mind(self):
        p = Printer(self)
        p.start()
        end = p.run(self.document(1))
        hint = p.menu(link(end, r'type="Submit" action="([^"]+)"'), p.values(choice="more"))
        end = p.menu(link(hint, r'type="Back" action="([^"]+)"'))
        self.assertIn("1 page scanned", end)
        p.choose(end, "more")
        end = p.run(None)                                               # nothing in the feeder
        self.assertIn("Nothing new was scanned", end)
        p.choose(end, "send")
        self.assertEqual(self.sent()[0][1], [200])

    def test_nothing_scanned_at_all(self):
        p = Printer(self)
        p.start()
        self.assertIn("no scan arrived", p.run(None))

    def test_printer_that_refuses_to_scan(self):
        p = Printer(self)
        p.start(scanColor="BW")
        self.assertIn("did not scan (code 42)", p.run(None, code="42"))
        self.assertIn("code 42, without scanning. Settings: BW, 300 dpi, A4, quality Normal", app.EVENTS[-1]["text"])
        p = Printer(self)
        p.start()
        app.EVENTS.clear()
        p.choose(p.run(self.document(1)), "send")
        self.assertFalse([e for e in app.EVENTS if "ended the scan" in e["text"]])      # quiet when all is well

    def test_scan_is_sent_when_nobody_answers(self):
        mock.patch.object(paperless, "ANSWER_SECONDS", 0.3).start()
        p = Printer(self)
        p.start()
        end = p.run(self.document(2))
        self.assertTrue(t.wait_for(lambda: PaperlessServer.documents, 5))
        self.assertIn("Sent to Paperless.", p.choose(end, "send"))       # a late answer does no harm
        self.assertEqual(len(PaperlessServer.documents), 1)

    def test_pages_are_turned_upright(self):
        self.turns = {201: 180, 202: 90}
        end = Printer(self).scan(self.document(3))
        self.assertIn("2 pages turned upright.", end)
        pages = PdfReader(io.BytesIO(PaperlessServer.documents[0][2])).pages
        self.assertEqual([p.rotation for p in pages], [0, 180, 90])
        PaperlessServer.documents = []
        Printer(self).scan(self.document(3), pages="separate")
        self.assertEqual([PdfReader(io.BytesIO(d[2])).pages[0].rotation for d in PaperlessServer.documents], [0, 180, 90])

    def test_unreadable_pdf_is_sent_whole(self):
        self.assertIn("Sent to Paperless.", Printer(self).scan(b"%PDF-1.3 broken", pages="separate"))
        self.assertEqual([d[2] for d in PaperlessServer.documents], [b"%PDF-1.3 broken"])

    def test_scans_survive_a_failure_to_put_them_together(self):
        a, b = self.document(1), self.document(1, 300)
        mock.patch.object(paperless.documents.Document, "build", side_effect=RuntimeError("odd")).start()
        p = Printer(self)
        p.start()
        p.choose(p.run(a), "more")
        p.choose(p.run(b), "send")
        self.assertEqual([d[2] for d in PaperlessServer.documents], [a, b])

    def test_document_has_a_size_limit(self):
        mock.patch.object(paperless, "MAX_DOCUMENT", len(self.document(1)) + 10).start()
        p = Printer(self)
        p.start()
        p.choose(p.run(self.document(1)), "more")
        end = p.run(self.document(1, 300))
        self.assertIn("Too large", end)
        p.choose(end, "send")
        self.assertEqual(self.sent()[0][1], [200])

    def test_failure_halfway_says_how_much_arrived(self):
        real = paperless.send_document

        def send(url, token, f, start, size, name, title=""):
            if name.endswith("-03.pdf"):
                raise paperless.PaperlessError("Paperless does not answer.")
            real(url, token, f, start, size, name)
        mock.patch.object(paperless, "send_document", send).start()
        end = Printer(self).scan(self.document(4), pages="separate")
        self.assertIn("Not sent", end)
        self.assertIn("Only 2 of 4 documents were sent.", end)

    ANNA, BEN = "a" * 40, "b" * 40

    def add(self, token, name="", url=None):
        r = self.req("POST", "/paperless", {"url": url or self.url, "token": token, "name": name})
        return json.loads(r.body).get("error", "")

    def names(self):
        return [p["name"] for p in json.loads(self.req("GET", "/status.json").body)["paperless"]["people"]]

    def test_choosing_who_receives_a_scan(self):
        PaperlessServer.people = {TOKEN: ("mihai", ""), self.ANNA: ("anna", "Anna"), self.BEN: (None, "")}
        self.assertEqual(self.names(), ["Default"])                     # from an earlier version
        self.assertEqual(self.add(self.ANNA), "")
        self.assertEqual(self.add(self.BEN, "Ben <3 & Co"), "")
        self.assertEqual(self.names(), ["mihai", "Anna", "Ben <3 & Co"])
        for name, token in (("Anna", self.ANNA), ("Ben &lt;3 &amp; Co", self.BEN), ("mihai", TOKEN)):
            p = Printer(self)
            p.menu("/start/judge/", "<x/>")
            who = p.menu("/service/list/submit/?" + ACCOUNT, p.values(service="paperless"))
            self.assertIn("Who is it for?", who)
            key = re.search(r'<Item value="([0-9a-f]+)">\s*<Label>%s</Label>' % re.escape(name), who)[1]
            ask = p.menu(link(who, r'type="Submit" action="([^"]+)"'), p.values(who=key))
            self.assertIn("One document per page", ask)
            self.assertEqual(p.menu(link(ask, r'type="Back" action="([^"]+)"')), who)
            form = p.menu(link(ask, r'type="Submit" action="([^"]+)"'), p.values(pages="one"))
            self.assertEqual(p.menu(link(form, r'type="Back" action="([^"]+)"')), ask)
            p.job = p.follow(p.menu(link(form, r'type="Submit" action="([^"]+)"'), p.values()))
            p.choose(p.run(self.document(1)), "more")                   # stays with the same person
            self.assertIn("Sent to Paperless for %s." % name, p.choose(p.run(self.document(1)), "send"))
            self.assertEqual(PaperlessServer.owners[-1], token)

    def test_no_question_for_one_person(self):
        p = Printer(self)
        self.assertIn("Sent to Paperless.", p.scan(self.document(1)))
        self.assertIn("One document per page", p.question)

    def test_choice_that_is_not_in_the_list(self):
        PaperlessServer.people = {self.ANNA: ("anna", "Anna")}
        self.add(self.ANNA)
        p = Printer(self)
        for who in ("", "f" * 12, "<x>"):
            self.assertIn("Who is it for?", p.menu("/paperless/who/?" + ACCOUNT, p.values(who=who)))
        for step in ("ask", "pages", "settings"):
            self.assertIn("Who is it for?", p.menu("/paperless/%s/?who=%s" % (step, "f" * 12), "<x/>"))

    def test_scan_survives_removal_of_the_person(self):
        PaperlessServer.people = {self.ANNA: ("anna", "Anna")}
        self.add(self.ANNA)
        anna = app.paperless_settings()[1][-1]
        p = Printer(self)
        form = p.menu(link(p.menu("/paperless/who/?" + ACCOUNT, p.values(who=anna.id)), r'type="Submit" action="([^"]+)"'), "<x/>")
        p.job = p.follow(p.menu(link(form, r'type="Submit" action="([^"]+)"'), p.values()))
        end = p.run(self.document(1))
        self.assertEqual(self.req("POST", "/paperless/remove", {"id": anna.id}).status, 200)
        self.assertIn("for Anna", p.choose(end, "send"))
        self.assertEqual(PaperlessServer.owners, [self.ANNA])

    def test_managing_people(self):
        new = "c" * 40
        PaperlessServer.people = {TOKEN: ("mihai", ""), self.ANNA: ("anna", "Anna"), new: ("anna", "Anna")}
        self.add(self.ANNA)
        self.assertEqual(self.add(new, "Annika"), "")                   # a new token for the same user
        self.assertEqual([(p.name, p.token) for p in app.paperless_settings()[1]], [("mihai", TOKEN), ("Annika", new)])
        self.assertIn("already someone called MIHAI", self.add(new, "MIHAI"))
        self.assertIn("refused", self.add("d" * 40))
        self.assertEqual(self.add(""), "")                              # only tests the connection
        self.assertEqual(len(self.names()), 2)
        PaperlessServer.people.pop(new)
        self.assertIn("Annika: Paperless refused the token", self.add(""))
        # tokens never move to another address
        PaperlessServer.owners = []
        self.assertIn("Enter the API token", self.add("", url="http://localhost:%d" % self.paper.server_address[1]))
        for person in app.paperless_settings()[1]:
            self.assertTrue(app.PAPERLESS.enabled())
            self.assertEqual(self.req("POST", "/paperless/remove", {"id": person.id}).status, 200)
        self.assertFalse(app.PAPERLESS.enabled())
        self.assertEqual(self.req("POST", "/paperless/remove", {"id": "x"}).status, 404)
        body = self.req("GET", "/status.json").body
        self.assertNotIn(TOKEN.encode(), body)

    def test_back_from_the_settings_returns_to_the_question(self):
        p = Printer(self)
        p.scan(self.document(1))
        self.assertEqual(p.menu(link(p.form, r'type="Back" action="([^"]+)"')), p.question)
        self.assertIn('value="dropbox"', p.menu(link(p.question, r'type="Back" action="([^"]+)"')))

    def test_no_question_without_the_pdf_library(self):
        mock.patch.object(paperless.documents, "available", lambda: False).start()
        p = Printer(self)
        self.assertIn("Scan Type", p.menu("/service/list/submit/?" + ACCOUNT, p.values(service="paperless")))
        job = app.PAPERLESS.new_job(back="/", chosen={k: d for k, _, _, d in paperless.CHOICES}, pages="one",
                                    person=app.paperless_settings()[1][0])
        p.job = p.follow(p.menu("/paperless/scan/?job=" + job, "<x/>"))
        self.assertIn("Sent to Paperless.", p.run(b"%PDF-1.3 x"))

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

    def test_internal_error_is_shown_and_logged(self):
        mock.patch.object(app.PAPERLESS, "answer", side_effect=AttributeError("odd")).start()
        p = Printer(self)
        self.assertIn("Bridge error", p.menu("/service/list/submit/?" + ACCOUNT, p.values(service="paperless")))
        self.assertIn("internal error at /service/list/submit/: AttributeError", app.EVENTS[-1]["text"])
        self.assertIn('value="dropbox"', p.menu("/start/judge/", "<x/>"))       # the connection lives on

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
        menu = paperless.Menu(lambda: ("http://x", [paperless.Person("a" * 12, "x", TOKEN)]), app.note)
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

        def save(url, token="", name=""):
            r = self.req("POST", "/paperless", {"url": url, "token": token, "name": name})
            return r.status, json.loads(r.body).get("error", "")
        self.assertIn("token", save(self.url)[1])
        self.assertIn("refused", save(self.url, "wrongwrong")[1])
        self.assertIn("not Paperless", save("http://127.0.0.1:%d" % self.port, TOKEN)[1])
        self.assertIn("does not answer", save("http://127.0.0.1:1", TOKEN)[1])
        for bad in ("ftp://x", "x", "http://", "http://u:p@x/", "http://x/?a", "http://x\r\ny", "http://x:99999"):
            self.assertIn("Enter an address", save(bad, TOKEN)[1], bad)
        self.assertIn("token", save(self.url, "a b\r\nX: y")[1])
        self.assertFalse(app.PAPERLESS.enabled())
        self.assertIn("Enter a name", save(self.url, TOKEN)[1])
        self.assertEqual(save(self.url + "/", TOKEN, "Me"), (200, ""))
        url, (person,) = app.paperless_settings()
        self.assertEqual((url, person.name, person.token), (self.url, "Me", TOKEN))
        self.assertEqual(save(self.url)[0], 200)                    # keeps the saved token
        # the saved token never goes to a different address, and is never shown
        self.assertIn("for this address", save("http://127.0.0.1:%d/other" % self.port)[1])
        for path in ("/status.json", "/recording.txt", "/telnet.log"):
            self.assertNotIn(TOKEN.encode(), self.req("GET", path).body)
        self.assertEqual(save(""), (200, ""))
        self.assertFalse(app.PAPERLESS.enabled())


@unittest.skipUnless(shutil.which("tesseract"), "tesseract is not installed")
class Upright(unittest.TestCase):
    """Real text recognition on drawn pages."""

    def page(self, lines, turn):
        from PIL import Image, ImageDraw, ImageFont
        image = Image.new("L", (1240, 1754), 255)
        font = ImageFont.load_default(34)
        for i, line in enumerate(lines):
            ImageDraw.Draw(image).text((120, 150 + i * 60), line, fill=20, font=font)
        f = io.BytesIO()
        image.rotate(-turn, expand=True).save(f, "PDF", resolution=150)
        return f.getvalue()

    def test_every_direction(self):
        text = ["Invoice number 4711", "Dear customer, thank you for your order.",
                "Please transfer the amount within thirty days.", "Kind regards from your garden center"] * 3
        for turn in (0, 90, 180, 270):
            self.assertEqual((turn + paperless.documents.turn_of(self.page(text, turn), 0)) % 360, 0, turn)

    def test_unclear_pages_are_left_alone(self):
        for lines in ([], ["OK"], ["4711 0815 1234", "99,50"]):
            self.assertEqual(paperless.documents.turn_of(self.page(lines, 180), 0), 0, lines)
