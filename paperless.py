"""A "Paperless" button for the printer's Web Connect menu.

Brother's server draws the printer's screens with XML and tells it where to upload.  This
adds a button to that menu and answers everything behind it here, so those scans go to
Paperless-ngx and never to Brother.  All other traffic passes through unchanged.
"""
import http.client
import io
import json
import re
import secrets
import select
import ssl
import tempfile
import threading
import time
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape, quoteattr

try:
    from pypdf import PdfReader, PdfWriter
except ImportError:             # the question about separate pages is left out then
    PdfReader = None

MENU_HOST = "moi.bwc.brother.com"
UPLOAD_HOST = "bcp.bwc.brother.com"
PREFIX = "/paperless/"
ICON_PATH = PREFIX + "icon.jpg"
MAX_SCAN = 500 << 20
SMALL = 1 << 20
SYSTEM_DATE = "1.3.6.1.2.1.25.1.2.0"            # the printer's clock
BOUNDARY = "----BRIDGEPAPERLESS"


class PaperlessError(Exception):
    """Message for the user, on the printer or in the web UI."""


# ------------------------------------------------------------- Paperless -----
def check_url(url):
    try:
        u = urlsplit(url)
        ok = u.scheme in ("http", "https") and u.hostname and (u.port or 1)
    except ValueError:
        ok = False
    if not ok or u.username or u.query or u.fragment or re.search(r"[\s\x00-\x1f\x7f]", url) or not url.isascii():
        raise PaperlessError("Enter an address like http://192.168.0.5:8000.")
    return url.rstrip("/")


def check_token(token):
    if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{8,200}", token):
        raise PaperlessError("Enter the API token from your Paperless profile.")
    return token


def request(url, token, method, path, body, headers, timeout, host=None):
    """One request; returns status and text. body() makes the body, so it can be sent again."""
    u = urlsplit(url)
    kind = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    con = kind(u.hostname, u.port, timeout=timeout)
    try:
        con.request(method, u.path.rstrip("/") + path, body and body(),
                    {"Authorization": "Token " + token, "Accept": "application/json",
                     **({"Host": host} if host else {}), **headers})
        r = con.getresponse()
        return r.status, r.read(64 << 10).decode("utf-8", "replace")
    except ssl.SSLCertVerificationError:
        raise PaperlessError("The certificate of Paperless is not trusted. Use its http address.") from None
    except (OSError, http.client.HTTPException):
        raise PaperlessError("Paperless does not answer. Check its address.") from None
    finally:
        con.close()


def reason(text):
    """The explanation in a JSON error answer, as one short line."""
    try:
        found = json.loads(text)
    except ValueError:
        return ""
    while isinstance(found, (dict, list)) and found:
        found = next(iter(found.values())) if isinstance(found, dict) else found[0]
    return " ".join(str(found).split())[:150] if found else ""


def call(url, token, method, path, body=None, headers=None, timeout=60):
    """A request to Paperless. Redirects are not followed: the token must not wander."""
    args = url, token, method, path, body, headers or {}, timeout
    status, text = request(*args)
    if status == 400 and not reason(text) and "HTTPS port" not in text:
        # Django turns away host names it was not set up for, but Paperless always knows this one
        again, answer = request(*args, host="localhost")
        if again == 400 and not reason(answer):
            raise PaperlessError("Paperless does not accept being called by this address (error 400). "
                                 "Add it to PAPERLESS_ALLOWED_HOSTS.")
        status, text = again, answer
    if status == 400 and "HTTPS port" in text:
        raise PaperlessError("This address needs https:// instead of http://.")
    if status in (401, 403):
        raise PaperlessError("Paperless refused the token.")
    if 300 <= status < 400:
        raise PaperlessError("Paperless redirects to another address. Enter that address instead.")
    if status == 404:
        raise PaperlessError("Something answers at that address, but it is not Paperless.")
    if status != 200:
        why = reason(text)
        raise PaperlessError("Paperless answered with error %d%s" % (status, ": " + why if why else "."))
    return text


def test(url, token):
    try:
        found = json.loads(call(url, token, "GET", "/api/documents/?page_size=1", timeout=10))
        if "count" in found:
            return
    except (ValueError, TypeError):
        pass
    raise PaperlessError("Something answers at that address, but it is not Paperless.")


class Slice:
    """Part of a file between a prefix and a suffix, readable by http.client."""

    def __init__(self, f, start, size, prefix, suffix):
        self.f, self.left, self.head, self.tail = f, size, prefix, suffix
        f.seek(start)

    def read(self, n=65536):
        if self.head:
            out, self.head = self.head, b""
        elif self.left:
            out = self.f.read(min(n, self.left))
            self.left = self.left - len(out) if out else 0
        else:
            out, self.tail = self.tail, b""
        return out


def send_document(url, token, f, start, size, name):
    mark = secrets.token_hex(16)
    head = ('--%s\r\nContent-Disposition: form-data; name="document"; filename="%s"\r\n'
            'Content-Type: application/pdf\r\n\r\n' % (mark, name)).encode()
    tail = ("\r\n--%s--\r\n" % mark).encode()
    call(url, token, "POST", "/api/documents/post_document/", lambda: Slice(f, start, size, head, tail),
         {"Content-Type": "multipart/form-data; boundary=" + mark, "Content-Length": str(len(head) + size + len(tail))})


def split_pages(f, start, size):
    """One PDF per page, or an empty list if there is only one page or the PDF is unreadable."""
    f.seek(start)
    try:
        pages = PdfReader(io.BytesIO(f.read(size))).pages
        out = []
        for page in pages if len(pages) > 1 else ():
            writer, one = PdfWriter(), io.BytesIO()
            writer.add_page(page)
            writer.write(one)
            out.append(one.getvalue())
        return out
    except Exception:           # pypdf raises many kinds for a damaged file
        raise ValueError("unreadable PDF") from None


# ---------------------------------------------------------------- screens -----
def crlf(text):
    return text.replace("\r\n", "\n").replace("\n", "\r\n").encode()


def commands(inner):
    return crlf('<?xml version="1.0" encoding="UTF-8"?>\n<SerioCommands version="1.1">\n%s\n</SerioCommands>\n' % inner)


def screen(inner):
    return commands('<DisplayForm>\n<Script>\n<![CDATA[<?xml version="1.0" encoding="UTF-8"?>\n<UiScreen>\n'
                    '%s\n</UiScreen>\n]]>\n</Script>\n</DisplayForm>' % inner)


def menu_button():
    return crlf('\n<Item value="paperless">\n<Label imgsrc="http://%s%s">Paperless</Label>\n'
                '<Details>\n<Detail >Paperless</Detail>\n</Details>\n</Item>\n' % (MENU_HOST, ICON_PATH))


CHOICES = (
    ("scanColor", "Scan Type", (("Color", "Color"), ("Gray", "Gray"), ("BW", "B&W")), "Color"),
    ("scanResolution", "Resolution", (("100", "100 dpi"), ("200", "200 dpi"), ("300", "300 dpi"),
                                      ("600", "600 dpi")), "300"),
    ("scanGlassSize", "Glass Scan Size", (("A4", "A4"), ("Letter", "Letter")), "A4"),
    ("scanJpgQuality", "File Size", (("Low", "Small"), ("Normal", "Medium"), ("High", "Large")), "Normal"),
)


def pages_screen(params, back):
    items = "\n".join('<Item value="%s">\n<Label>%s</Label>\n</Item>' % x for x in (
        ("one", "One document"), ("separate", "One document per page")))
    return screen('<Operations>\n<Op type="Submit" action=%s />\n<Op type="Back" action=%s />\n</Operations>\n'
                  '<IoScreen>\n<IoObject>\n<Title>Separate the pages?</Title>\n'
                  '<Selection id="pages" display="Top" imgsrc="http://%s%s" multiple="false">\n%s\n</Selection>\n'
                  '</IoObject>\n</IoScreen>'
                  % (quoteattr(PREFIX + "pages/?" + params), quoteattr(back), MENU_HOST, ICON_PATH, items))


def settings_screen(params, back, pages="one"):
    fields = "\n".join(
        '<IoObject>\n<Title>%s</Title>\n<Selection id="%s" multiple="false">\n%s\n</Selection>\n</IoObject>' % (
            title, key, "\n".join('<Item selected="%s" value="%s">\n<Label>%s</Label>\n</Item>' % (
                "true" if value == default else "false", value, escape(label)) for value, label in options))
        for key, title, options, default in CHOICES)
    return screen('<Title>Scan to Paperless</Title>\n<Operations>\n<Op type="Submit" action=%s></Op>\n'
                  '<Op type="Back" action=%s></Op>\n</Operations>\n<IoScreen>\n%s\n</IoScreen>'
                  % (quoteattr(PREFIX + "settings/?pages=%s&%s" % (pages, params)), quoteattr(back), fields))


def message_screen(title, text, action):
    return screen('<Operations>\n<Op type="Submit" action=%s />\n</Operations>\n<IoScreen>\n<IoObject>\n'
                  '<Title>%s</Title>\n<Message>%s</Message>\n</IoObject>\n</IoScreen>'
                  % (quoteattr(action), escape(title), escape(text)))


def upload_template(name):
    return ('--%s\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\n'
            'Content-Type: application/octet-stream\r\n\r\n___FILE_DATA___\r\n--%s--\r\n' % (BOUNDARY, name, BOUNDARY))


class Menu:
    """The screens and uploads behind the Paperless button."""

    def __init__(self, settings, note):
        self.settings, self.note = settings, note       # settings() -> (url, token)
        self.lock = threading.Lock()
        self.jobs = {}

    def enabled(self):
        return all(self.settings())

    def new_job(self, **job):
        with self.lock:
            now = time.monotonic()
            self.jobs = {k: v for k, v in self.jobs.items() if v["until"] > now}
            if len(self.jobs) >= 20:
                self.jobs.pop(next(iter(self.jobs)))
            key = secrets.token_hex(12)
            self.jobs[key] = {"until": now + 3600, "sent": 0, "error": "", **job}
            return key

    def answer(self, target, body):
        """XML for a request that belongs to the button, or None if it is Brother's."""
        url = urlsplit(target)
        values = dict(re.findall(rb"<Key>([\w.]+)</Key>\s*<(?:Hex)?Value>([^<]*)<", body))
        # the printer's reference to its own stored accounts, handed back when returning to the menu
        params = next(iter(re.findall(r"(?:^|&)(params=dbMibKey[\w%.:~+*-]*)", url.query)), "")
        back = "/service/list/backindex/?service=onenote" + ("&" + params if params else "")
        if url.path == "/service/list/submit/" and values.get(b"service") == b"paperless":
            return pages_screen(params, back) if PdfReader else settings_screen(params, back)
        if not url.path.startswith(PREFIX):
            return None
        step = url.path[len(PREFIX):].strip("/")
        if step == "ask":
            return pages_screen(params, back)
        if step == "pages":
            pages = "separate" if values.get(b"pages") == b"separate" else "one"
            return settings_screen(params, PREFIX + "ask/?" + params, pages)
        if step == "settings":
            chosen = {}
            for key, _, options, default in CHOICES:
                value = values.get(key.encode(), b"").decode("latin-1")
                chosen[key] = value if value in dict(options) else default
            separate = PdfReader is not None and parse_qs(url.query).get("pages") == ["separate"]
            job = self.new_job(back=back, chosen=chosen, name="", separate=separate, remark="")
            return commands("<ReadDb>\n<ReadDbProfiles>\n<ReadDbProfile>\n<Key>%s</Key>\n</ReadDbProfile>\n"
                            "</ReadDbProfiles>\n<JobFinAckUrl>%sscan/?job=%s</JobFinAckUrl>\n</ReadDb>"
                            % (SYSTEM_DATE, PREFIX, job))
        key = parse_qs(url.query).get("job", [""])[0]
        job = self.jobs.get(key)
        if job is None:
            return message_screen("Paperless", "This scan has expired. Please start again.", back)
        if step == "scan":
            job["name"] = "scan-%s" % printer_time(values.get(SYSTEM_DATE.encode(), b""))
            c = job["chosen"]
            return commands(
                "<IoScanAndUload>\n<ColorMode>%s</ColorMode>\n<Resolution>%s</Resolution>\n<DocSize>%s</DocSize>\n"
                "<JpgQuality>%s</JpgQuality>\n<UlFileType>PDF</UlFileType>\n"
                "<FileInfoAckUrl>%sfile/?job=%s</FileInfoAckUrl>\n<EachUloadAckUrl>%snext/?job=%s</EachUloadAckUrl>\n"
                "<JobFinAckUrl>%sdone/?job=%s</JobFinAckUrl>\n</IoScanAndUload>\n<DisplayInfo>\n<Script>\n"
                '<![CDATA[<?xml version="1.0" encoding="UTF-8"?>\n<UiScreen>\n<NullScreen/>\n</UiScreen>\n]]>\n'
                "</Script>\n</DisplayInfo>" % (c["scanColor"], c["scanResolution"], c["scanGlassSize"],
                                                c["scanJpgQuality"], PREFIX, key, PREFIX, key, PREFIX, key))
        if step == "file":
            size = re.search(rb"<FileSize>([0-9]{1,10})</FileSize>", body)
            if not size:
                return message_screen("Paperless", "The printer did not say how large the scan is.", job["back"])
            template = upload_template(job["name"] + ".pdf")
            length = len(template) - len("___FILE_DATA___") + int(size.group(1))
            return commands(
                "<IoStartUload>\n<UlFile>\n<FileId>SCAN_UPLOAD_DATA</FileId>\n<DestUrl>https://%s%supload/?job=%s</DestUrl>\n"
                "<ContentLength>%d</ContentLength>\n</UlFile>\n<AdditionalHttpHeaders>\n<HttpHeader>\n"
                "<HeaderName>Content-Type</HeaderName>\n<HeaderValue>multipart/form-data; boundary=%s</HeaderValue>\n"
                "</HttpHeader>\n</AdditionalHttpHeaders>\n<CallbackHttpHeaders>\n"
                "<CallbackHttpHeader>Content-Type</CallbackHttpHeader>\n</CallbackHttpHeaders>\n<UlMethod>POST</UlMethod>\n"
                "<Template>%s</Template>\n</IoStartUload>"
                % (UPLOAD_HOST, PREFIX, key, length, BOUNDARY, escape(template, {'"': "&quot;"})))
        if step == "next":
            return commands("<IoContinueUloading>\n<Continue>Upload</Continue>\n</IoContinueUloading>")
        if step == "done":
            if job["error"]:
                return message_screen("Not sent", job["error"], job["back"])
            if not job["sent"]:
                return message_screen("Not sent", "No scan arrived at the bridge.", job["back"])
            text = "Sent to Paperless as %d documents." % job["sent"] if job["sent"] > 1 else "Sent to Paperless."
            return message_screen("Completed", text + job["remark"], job["back"])
        return message_screen("Paperless", "Unknown step.", back)

    def upload(self, target, f, size):
        """Pass an uploaded scan on. The result shows on the printer in the last step."""
        job = self.jobs.get(parse_qs(urlsplit(target).query).get("job", [""])[0])
        if job is None:
            return False
        try:
            f.seek(0)
            head = f.read(4096)
            start = head.find(b"\r\n\r\n") + 4
            tail = len("\r\n--%s--\r\n" % BOUNDARY)
            if start < 4 or b'name="file"' not in head[:start] or size - start - tail <= 0:
                raise PaperlessError("The scan arrived damaged.")
            size -= start + tail
            pages = []
            if job["separate"]:
                try:
                    pages = split_pages(f, start, size)
                except ValueError:
                    # better one document than no document
                    job["remark"] = " The pages could not be separated."
                    self.note("could not separate the pages of %s.pdf" % job["name"], "error")
            url, token = self.settings()
            for i, page in enumerate(pages, 1):
                send_document(url, token, io.BytesIO(page), 0, len(page), "%s-page-%02d.pdf" % (job["name"], i))
                job["sent"] += 1
            if not pages:
                send_document(url, token, f, start, size, job["name"] + ".pdf")
                job["sent"] += 1
            self.note("sent %s.pdf to Paperless, %d kB%s" % (
                job["name"], size // 1000, " as %d documents" % len(pages) if pages else ""))
        except PaperlessError as e:
            job["error"] = str(e)
            if job["sent"]:
                job["error"] += " Only the first %d pages were sent." % job["sent"]
            self.note("scan not sent to Paperless: %s" % e, "error")
        return True


def printer_time(value):
    """20261225-123400 from the printer's clock (SNMP DateAndTime), else the time here in UTC."""
    try:
        b = bytes.fromhex(value.decode("ascii"))
        when = datetime(b[0] * 256 + b[1], b[2], b[3], b[4], b[5], min(b[6], 59))
    except (ValueError, IndexError):
        when = datetime.now(timezone.utc)
    return when.strftime("%Y%m%d-%H%M%S")


# ------------------------------------------------------------- connection -----
class Reader:
    """Buffered reads from a socket; every byte is reported to count()."""

    def __init__(self, sock, count):
        self.sock, self.count, self.buf = sock, count, b""

    def fill(self):
        d = self.sock.recv(16384)
        if d:
            self.count(d)
            self.buf += d
        return bool(d)

    def head(self):
        """The next message head including its blank line, or b"" if there is none."""
        while b"\r\n\r\n" not in self.buf:
            try:
                if len(self.buf) > 64 << 10 or not self.fill():
                    return b""
            except OSError:                             # gone, or idle for too long
                return b""
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        return head + b"\r\n\r\n"

    def take(self, n):
        """Up to n bytes in pieces."""
        while n:
            if not self.buf and not self.fill():
                raise ConnectionError("connection ended early")
            d, self.buf = self.buf[:n], self.buf[n:]
            n -= len(d)
            yield d

    def line(self):
        while b"\r\n" not in self.buf:
            if len(self.buf) > 8192 or not self.fill():
                raise ConnectionError("connection ended early")
        line, _, self.buf = self.buf.partition(b"\r\n")
        return line + b"\r\n"

    def body(self, headers, response, raw=True):
        """The body in pieces: as sent on the wire, or decoded when raw is false."""
        if "chunked" in headers.get("transfer-encoding", "").lower():
            while True:
                line = self.line()
                if raw:
                    yield line
                size = number(line.split(b";")[0].strip(), rb"[0-9A-Fa-f]{1,8}", 16)
                if size:
                    yield from self.take(size)
                    end = self.line()
                    if raw:
                        yield end
                    continue
                while True:                             # trailers up to the empty line
                    end = self.line()
                    if raw:
                        yield end
                    if end == b"\r\n":
                        return
        elif "content-length" in headers:
            yield from self.take(content_length(headers))
        elif response:
            while self.buf or self.fill():
                d, self.buf = self.buf, b""
                yield d


def number(text, pattern, base=10):
    if not re.fullmatch(pattern, text):
        raise ValueError("bad length in message")
    return int(text, base)


def content_length(headers):
    return number(headers.get("content-length", "0"), r"[0-9]{1,12}")


def parse_head(head):
    first, *lines = head.decode("latin-1").split("\r\n")
    return first.split(" ", 2), {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines if x)}


def without(head, *names):
    return b"\r\n".join(x for x in head.split(b"\r\n") if x.split(b":")[0].strip().lower() not in names)


def reply(sock, count, body, ctype=b"text/xml;charset=UTF-8", status=b"200 OK"):
    data = (b"HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s"
            % (status, ctype, len(body), body))
    count(data)
    sock.sendall(data)


def is_ours(head):
    line = head.split(b"\r\n")[0].split(b" ")
    return len(line) > 1 and line[1].startswith(PREFIX.encode())


def serve_uploads(client, menu, count_up, count_down, folder):
    """Take scans meant for Paperless. Returns what was read if the request is Brother's."""
    client.settimeout(60)
    reader = Reader(client, lambda d: None)
    while True:
        head = reader.head()
        if not is_ours(head):
            return head + reader.buf
        count_up(head)
        (_, target, _), headers = parse_head(head)
        size = content_length(headers)
        if not 0 < size <= MAX_SCAN:
            reply(client, count_down, b"", status=b"413 Payload Too Large")
            return b""
        if headers.get("expect", "").lower() == "100-continue":
            client.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        with tempfile.TemporaryFile(dir=folder) as f:
            for d in reader.take(size):
                count_up(d)
                f.write(d)
            if menu.upload(target, f, size):
                reply(client, count_down, b'{"errorCode":"00","errorDetail":"000"}', b"application/json;charset=UTF-8")
            else:
                reply(client, count_down, b"", status=b"404 Not Found")


def serve_menu(client, dial, menu, count_up, count_down):
    """Sit between the printer and Brother's menu server, one request at a time."""
    client.settimeout(300)
    up = None
    try:
        reader, server = Reader(client, count_up), None
        while True:
            head = reader.head()
            if not head:
                return
            (method, target, _), headers = parse_head(head)
            content_length(headers)                     # refuse a bad length before passing it on
            if headers.get("expect", "").lower() == "100-continue":
                client.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                head = without(head, b"expect")
            body = reader.body(headers, False)
            if target.startswith((PREFIX, "/service/list/submit/")):
                kept = b"".join(limited(reader.body(headers, False, raw=False)))
                xml = menu.answer(target, kept)
                if xml is not None:
                    reply(client, count_down, xml)
                    continue
                head = without(head, b"transfer-encoding", b"content-length")[:-2] + b"Content-Length: %d\r\n\r\n" % len(kept)
                body = [kept]
            # the server hangs up while the printer is busy scanning: start a new connection then
            if up is not None and select.select([up], [], [], 0)[0]:
                up.close()
                up = None
            if up is None:
                up = dial()
                up.settimeout(120)
                server = Reader(up, lambda d: None)
            up.sendall(head)
            for d in body:
                up.sendall(d)
            if not pass_answer(server, client, method, count_down):
                return
    finally:
        if up is not None:
            up.close()


def limited(pieces, limit=SMALL):
    size = 0
    for d in pieces:
        size += len(d)
        if size > limit:
            raise ValueError("message too large")
        yield d


def pass_answer(server, client, method, count):
    def send(d):
        count(d)
        client.sendall(d)
    while True:
        head = server.head()
        if not head:
            return False
        (_, status, *_), headers = parse_head(head)
        if not status.startswith("1"):
            break
        send(head)
    if method == "HEAD" or status in ("204", "304"):
        send(head)
        return True
    if "xml" in headers.get("content-type", "") and "content-encoding" not in headers:
        try:
            data = b"".join(limited(server.body(headers, True, raw=False)))
        except ValueError:
            return False
        # new buttons go first, right after the opening tag of the list of services
        data = re.sub(rb'<Selection\s+id="service"[^>]*>', lambda m: m.group(0) + menu_button(), data, count=1)
        send(without(head, b"transfer-encoding", b"content-length")[:-2] + b"Content-Length: %d\r\n\r\n" % len(data) + data)
    else:
        send(head)
        for d in server.body(headers, True):
            send(d)
    closing = headers.get("connection", "").lower() == "close"
    return not closing and ("content-length" in headers or "transfer-encoding" in headers)
