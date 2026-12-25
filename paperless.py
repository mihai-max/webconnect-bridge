"""A "Paperless" button for the printer's Web Connect menu.

Brother's server draws the printer's screens with XML and tells it where to upload.  This
adds a button to that menu and answers everything behind it here, so those scans go to
Paperless-ngx and never to Brother.  All other traffic passes through unchanged.
"""
import hashlib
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
from collections import namedtuple
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape, quoteattr

import documents
import sorter

MENU_HOST = "moi.bwc.brother.com"
UPLOAD_HOST = "bcp.bwc.brother.com"
PREFIX = "/paperless/"
ICON_PATH = PREFIX + "icon.jpg"
MAX_SCAN = 500 << 20
MAX_PEOPLE = 20
MAX_NAME = 30
MAX_DOCUMENT = 600 << 20        # all runs of one document together
ANSWER_SECONDS = 300            # without an answer on the printer, the scan is sent as it is
SCAN_SECONDS = 1800
WAIT_KEY = "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.1.2.65.1.100.0"  # what Brother has it read while waiting
SMALL = 1 << 20
SYSTEM_DATE = "1.3.6.1.2.1.25.1.2.0"            # the printer's clock
BOUNDARY = "----BRIDGEPAPERLESS"


# Someone who receives scans. Paperless makes the user of the token the owner of a document.
Person = namedtuple("Person", "id name token")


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


def identify(url, token, name=""):
    """The person behind a token. A name is only needed if Paperless does not tell it."""
    try:
        user = json.loads(call(url, token, "GET", "/api/ui_settings/", timeout=10))["user"]
        login, known = str(user["username"]), str(user.get("first_name") or user["username"])
    except (PaperlessError, ValueError, KeyError, TypeError, AttributeError):
        login = known = ""                              # not every user may read this
    name = " ".join("".join(ch if ch.isprintable() else " " for ch in name or known).split())[:MAX_NAME].strip()
    if not name:
        raise PaperlessError("Paperless does not tell whose token this is. Enter a name.")
    key = "user:" + login if login else "name:" + name.lower()
    return Person(hashlib.sha256(key.encode()).hexdigest()[:12], name, token)


def add_person(people, new):
    """The list with someone added, or updated if they are already in it."""
    if any(p.name.lower() == new.name.lower() and p.id != new.id for p in people):
        raise PaperlessError("There is already someone called %s. Enter another name." % new.name)
    out = [new if p.id == new.id else p for p in people]
    if new not in out:
        out.append(new)
    if len(out) > MAX_PEOPLE:
        raise PaperlessError("No more than %d people are possible." % MAX_PEOPLE)
    return out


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


def send_document(url, token, f, start, size, name, title=""):
    mark = secrets.token_hex(16)
    head = b""
    if title:
        head = ('--%s\r\nContent-Disposition: form-data; name="title"\r\n\r\n%s\r\n' % (mark, title)).encode()
    head += ('--%s\r\nContent-Disposition: form-data; name="document"; filename="%s"\r\n'
            'Content-Type: application/pdf\r\n\r\n' % (mark, name)).encode()
    tail = ("\r\n--%s--\r\n" % mark).encode()
    call(url, token, "POST", "/api/documents/post_document/", lambda: Slice(f, start, size, head, tail),
         {"Content-Type": "multipart/form-data; boundary=" + mark, "Content-Length": str(len(head) + size + len(tail))})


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


def list_screen(title, field, items, action, back):
    """A question with one answer."""
    return screen('<Operations>\n<Op type="Submit" action=%s />\n<Op type="Back" action=%s />\n</Operations>\n'
                  '<IoScreen>\n<IoObject>\n<Title>%s</Title>\n'
                  '<Selection id="%s" display="Top" imgsrc="http://%s%s" multiple="false">\n%s\n</Selection>\n'
                  '</IoObject>\n</IoScreen>'
                  % (quoteattr(action), quoteattr(back), escape(title), field, MENU_HOST, ICON_PATH, "\n".join(
                      '<Item value="%s">\n<Label>%s</Label>\n</Item>' % (value, escape(label)) for value, label in items)))


def who_screen(people, params, back):
    return list_screen("Who is it for?", "who", [(p.id, p.name) for p in people], PREFIX + "who/?" + params, back)


def pages_screen(params, back, can_sort=False):
    items = [("one", "One document"), ("separate", "One document per page")]
    if can_sort:
        items.append(("sort", "Sort into documents"))
    return list_screen("What are the pages?", "pages", items, PREFIX + "pages/?" + params, back)


def settings_screen(params, back, pages="one"):
    fields = "\n".join(
        '<IoObject>\n<Title>%s</Title>\n<Selection id="%s" multiple="false">\n%s\n</Selection>\n</IoObject>' % (
            title, key, "\n".join('<Item selected="%s" value="%s">\n<Label>%s</Label>\n</Item>' % (
                "true" if value == default else "false", value, escape(label)) for value, label in options))
        for key, title, options, default in CHOICES)
    return screen('<Title>Scan to Paperless</Title>\n<Operations>\n<Op type="Submit" action=%s></Op>\n'
                  '<Op type="Back" action=%s></Op>\n</Operations>\n<IoScreen>\n%s\n</IoScreen>'
                  % (quoteattr(PREFIX + "settings/?pages=%s&%s" % (pages, params)), quoteattr(back), fields))


def message_screen(title, text, action, back=""):
    back = '<Op type="Back" action=%s />\n' % quoteattr(back) if back else ""
    return screen('<Operations>\n<Op type="Submit" action=%s />\n%s</Operations>\n<IoScreen>\n<IoObject>\n'
                  '<Title>%s</Title>\n<Message>%s</Message>\n</IoObject>\n</IoScreen>'
                  % (quoteattr(action), back, escape(title), escape(text)))


def more_screen(key, title, can_add_backs):
    items = [("send", "Finish and send"), ("more", "Scan more pages"), ("backs", "Scan the back sides"),
             ("discard", "Discard the scan")]
    return screen('<Operations>\n<Op type="Submit" action="%schoice/?job=%s" />\n</Operations>\n<IoScreen>\n<IoObject>\n'
                  '<Title>%s</Title>\n<Selection id="choice" display="Top" imgsrc="http://%s%s" multiple="false">\n%s\n'
                  '</Selection>\n</IoObject>\n</IoScreen>'
                  % (PREFIX, key, escape(title), MENU_HOST, ICON_PATH,
                     "\n".join('<Item value="%s">\n<Label>%s</Label>\n</Item>' % x for x in items
                               if x[0] != "backs" or can_add_backs)))


def read_screen(oid, action):
    """Has the printer read a value and come back; Brother also uses this to make it wait."""
    return commands("<ReadDb>\n<ReadDbProfiles>\n<ReadDbProfile>\n<Key>%s</Key>\n</ReadDbProfile>\n"
                    "</ReadDbProfiles>\n<JobFinAckUrl>%s</JobFinAckUrl>\n</ReadDb>" % (oid, escape(action)))


def scan_screen(key, chosen):
    return commands(
        "<IoScanAndUload>\n<ColorMode>%s</ColorMode>\n<Resolution>%s</Resolution>\n<DocSize>%s</DocSize>\n"
        "<JpgQuality>%s</JpgQuality>\n<UlFileType>PDF</UlFileType>\n"
        "<FileInfoAckUrl>%sfile/?job=%s</FileInfoAckUrl>\n<EachUloadAckUrl>%snext/?job=%s</EachUloadAckUrl>\n"
        "<JobFinAckUrl>%sdone/?job=%s</JobFinAckUrl>\n</IoScanAndUload>\n<DisplayInfo>\n<Script>\n"
        '<![CDATA[<?xml version="1.0" encoding="UTF-8"?>\n<UiScreen>\n<NullScreen/>\n</UiScreen>\n]]>\n'
        "</Script>\n</DisplayInfo>" % (chosen["scanColor"], chosen["scanResolution"], chosen["scanGlassSize"],
                                        chosen["scanJpgQuality"], PREFIX, key, PREFIX, key, PREFIX, key))


def pages_text(n):
    return "%d page%s" % (n, "" if n == 1 else "s")


class Job:
    """One document on its way from the printer to Paperless."""

    def __init__(self, back, chosen, pages, person, shared=False):
        self.person, self.shared = person, shared       # shared: other people use the button too
        self.back, self.chosen, self.pages = back, chosen, pages       # pages: one, separate or sort
        self.name = ""
        self.lock = threading.RLock()
        self.document = documents.Document() if documents.available() else None
        self.whole = []             # PDFs that cannot be taken apart, sent as they are
        self.adding = "more"        # what the next upload is: more pages or back sides
        self.arrived = False        # something came in during this run of the scanner
        self.asked = False          # the printer wanted to send something in this run
        self.remark = ""            # shown above the next question
        self.state = "open"         # open, sending, done
        self.result = "", ""        # title and text of the last screen
        self.finished = threading.Event()
        self.timer = None


def upload_template(name):
    return ('--%s\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\n'
            'Content-Type: application/octet-stream\r\n\r\n___FILE_DATA___\r\n--%s--\r\n' % (BOUNDARY, name, BOUNDARY))


class Menu:
    """The screens and uploads behind the Paperless button."""

    def __init__(self, settings, note, ai=lambda: sorter.Settings("", "", "", "")):
        self.settings, self.note = settings, note       # settings() -> (url, list of Person)
        self.ai = ai                                    # ai() -> sorter.Settings
        self.lock = threading.Lock()
        self.jobs = {}

    def enabled(self):
        return all(self.settings())

    def new_job(self, **options):
        with self.lock:
            # finished ones first, then the oldest; an open one still gets sent by its timer
            while len(self.jobs) >= 20:
                old = next((k for k, j in self.jobs.items() if j.state == "done"), next(iter(self.jobs)))
                del self.jobs[old]
            key = secrets.token_hex(12)
            self.jobs[key] = Job(**options)
            return key

    def expect(self, job, seconds):
        """If the printer falls silent for this long, send what has been scanned so far."""
        def send():
            with job.lock:
                if job.timer is timer and job.state == "open" and (job.whole or job.document and job.document.count):
                    self.note("no answer on the printer, so %s is sent as it is" % job.name)
                    self.send(job)
        timer = threading.Timer(seconds, send)
        timer.daemon = True
        with job.lock:
            if job.timer:
                job.timer.cancel()
            job.timer = timer
            timer.start()

    def send(self, job):
        with job.lock:
            if job.state != "open":
                return
            job.state = "sending"
            if job.timer:
                job.timer.cancel()
        threading.Thread(target=self.deliver, args=(job,), daemon=True).start()

    def grouping(self, job):
        """Which pages form a document, the titles if known, and a remark for the printer."""
        count = job.document.count
        if job.pages == "separate":
            return [[i] for i in range(count)], [], ""
        if job.pages == "sort" and count > 1:
            try:
                found = sorter.sort(self.ai(), job.document.texts())
                self.note("%s: %s sorted into %d documents: %s" % (job.name, pages_text(count), len(found), "; ".join(
                    ", ".join(str(p + 1) for p in pages) for _, pages in found)))
                return [pages for _, pages in found], [title for title, _ in found], ""
            except Exception as e:
                why = str(e) if isinstance(e, sorter.SortError) else "%s: %s" % (type(e).__name__, e)
                self.note("%s could not be sorted, sending one document: %s" % (job.name, why), "error")
                return None, [], " The pages could not be sorted."
        return None, [], ""

    def deliver(self, job):
        sent = total = 0
        try:
            pdfs, turned, titles, remark = [], 0, [], ""
            if job.document and job.document.count:
                try:
                    groups, titles, remark = self.grouping(job)
                    pdfs, turned = job.document.build(groups)
                except Exception as e:
                    # better the scans as they came than nothing
                    self.note("could not put %s together: %r" % (job.name, e), "error")
                    seen = {id(b): b for part in job.document.parts for b, _ in part}
                    pdfs, titles = [b.data for b in seen.values()], []
            pdfs += job.whole
            total = len(pdfs)
            url, token = self.settings()[0], job.person.token
            for i, pdf in enumerate(pdfs, 1):
                name = job.name + ("-%02d" % i if total > 1 else "") + ".pdf"
                send_document(url, token, io.BytesIO(pdf), 0, len(pdf), name, titles[i - 1] if i <= len(titles) else "")
                sent += 1
            text = "Sent to Paperless%s%s." % (" for " + job.person.name if job.shared else "",
                                               " as %d documents" % total if total > 1 else "")
            if turned:
                text += " %s turned upright." % pages_text(turned).capitalize()
            text += remark
            job.result = "Completed", text
            self.note("%s: %s" % (job.name, text))
        except Exception as e:
            text = str(e) if isinstance(e, PaperlessError) else "The bridge failed: %r" % (e,)
            if sent:
                text += " Only %d of %d documents were sent." % (sent, total)
            job.result = "Not sent", text
            self.note("%s not sent to Paperless: %s" % (job.name, text), "error")
        job.document, job.whole = None, []
        job.state = "done"
        job.finished.set()

    def question(self, key, job, title=""):
        count = job.document.count
        self.expect(job, ANSWER_SECONDS)
        title = (title or job.remark or "%s scanned" % pages_text(count))
        job.remark = ""
        return more_screen(key, title, job.document.can_add_backs)

    def choose(self, key, job, choice):
        with job.lock:
            if job.state != "open":
                return read_screen(WAIT_KEY, "%swait/?job=%s&n=1" % (PREFIX, key))
            if choice in ("more", "backs"):
                if choice == "backs" and not job.document.can_add_backs:
                    return self.question(key, job)
                job.adding = choice
                self.expect(job, ANSWER_SECONDS)
                text = ("Turn the whole stack over, put it back in and press OK." if choice == "backs"
                        else "Put in the next pages and press OK.")
                return message_screen("Back sides" if choice == "backs" else "More pages", text,
                                      "%srun/?job=%s" % (PREFIX, key), "%sagain/?job=%s" % (PREFIX, key))
            if choice == "discard":
                job.state = "done"
                job.timer.cancel()
                job.document = None
                job.result = "Discarded", "Nothing was sent."
                job.finished.set()
                self.note("%s discarded on the printer" % job.name)
            else:
                self.send(job)
        return read_screen(WAIT_KEY, "%swait/?job=%s&n=1" % (PREFIX, key))

    def answer(self, target, body):
        """XML for a request that belongs to the button, or None if it is Brother's."""
        url = urlsplit(target)
        values = dict(re.findall(rb"<Key>([\w.]+)</Key>\s*<(?:Hex)?Value>([^<]*)<", body))
        # the printer's reference to its own stored accounts, handed back when returning to the menu
        params = next(iter(re.findall(r"(?:^|&)(params=dbMibKey[\w%.:~+*-]*)", url.query)), "")
        menu = "/service/list/backindex/?service=onenote" + ("&" + params if params else "")
        people = self.settings()[1]
        chosen_id = next(iter(re.findall(r"(?:^|&)who=([0-9a-f]{12})(?:&|$)", url.query)), "")
        step = url.path[len(PREFIX):].strip("/") if url.path.startswith(PREFIX) else ""
        if url.path == "/service/list/submit/" and values.get(b"service") == b"paperless":
            step = "ask"
        elif not url.path.startswith(PREFIX):
            return None
        if step == "who":
            chosen_id, step = values.get(b"who", b"").decode("latin-1"), "ask"
        person = people[0] if len(people) == 1 else next((p for p in people if p.id == chosen_id), None)
        start = "&".join(x for x in (params, "who=" + person.id if person else "") if x)
        back = menu
        if step in ("ask", "pages", "settings") and not person:
            return who_screen(people, params, menu)
        if step == "ask" and documents.available():
            return pages_screen(start, PREFIX + "people/?" + params if len(people) > 1 else menu,
                                sorter.enabled(self.ai()))
        if step == "ask":
            return settings_screen(start, menu)
        if step == "people":
            return who_screen(people, params, menu)
        if step == "pages":
            pages = values.get(b"pages", b"").decode("latin-1")
            return settings_screen(start, PREFIX + "ask/?" + start, pages if pages in ("separate", "sort") else "one")
        if step == "settings":
            chosen = {}
            for key, _, options, default in CHOICES:
                value = values.get(key.encode(), b"").decode("latin-1")
                chosen[key] = value if value in dict(options) else default
            pages = parse_qs(url.query).get("pages", ["one"])[0]
            job = self.new_job(back=menu, chosen=chosen, pages=pages if pages in ("separate", "sort") else "one",
                               person=person, shared=len(people) > 1)
            return read_screen(SYSTEM_DATE, "%sscan/?job=%s" % (PREFIX, job))
        key = parse_qs(url.query).get("job", [""])[0]
        job = self.jobs.get(key)
        if job is None:
            return message_screen("Paperless", "This scan has expired. Please start again.", back)
        if step in ("scan", "run"):
            with job.lock:
                if job.state != "open":
                    return read_screen(WAIT_KEY, "%swait/?job=%s&n=1" % (PREFIX, key))
                if step == "scan":
                    job.name = "scan-%s" % printer_time(values.get(SYSTEM_DATE.encode(), b""))
                job.arrived = job.asked = False
                self.expect(job, SCAN_SECONDS)
            return scan_screen(key, job.chosen)
        if step == "choice":
            return self.choose(key, job, values.get(b"choice", b"").decode("latin-1"))
        if step == "again":
            return self.question(key, job) if job.state == "open" else read_screen(
                WAIT_KEY, "%swait/?job=%s&n=1" % (PREFIX, key))
        if step == "wait":
            if job.finished.wait(3):
                return message_screen(*job.result, job.back)
            n = int(next(iter(re.findall(r"(?:^|&)n=([0-9]{1,4})(?:&|$)", url.query)), "1")) + 1
            if n > (10 if job.pages == "sort" else 200):
                # sorting a pile can take minutes, and nobody has to wait for it here
                return message_screen("Sorting" if job.pages == "sort" else "Still sending",
                                      "This goes on without the printer. Look in Paperless in a few minutes.", job.back)
            return read_screen(WAIT_KEY, "%swait/?job=%s&n=%d" % (PREFIX, key, n))
        if step == "file":
            job.asked = True
            size = re.search(rb"<FileSize>([0-9]{1,10})</FileSize>", body)
            if not size:
                return message_screen("Paperless", "The printer did not say how large the scan is.", job.back)
            template = upload_template(job.name + ".pdf")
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
            code = self.scan_result(job, body)
            with job.lock:
                have = job.whole or job.document and job.document.count
                if job.state == "open" and not have:
                    return message_screen(
                        "Nothing scanned", "The printer did not scan (code %s). Try again with the scan type Color." % code
                        if code != "1" else "The printer reported success, but no scan arrived.", job.back)
                if job.state == "open" and not job.whole and job.document:
                    return self.question(key, job, "" if job.arrived else "Nothing new was scanned")
                self.send(job)
            return read_screen(WAIT_KEY, "%swait/?job=%s&n=1" % (PREFIX, key))
        return message_screen("Paperless", "Unknown step.", back)

    def scan_result(self, job, body):
        """The printer's own verdict on a run of the scanner; 1 means it went well."""
        code = next(iter(re.findall(rb"<ErrorInfo>([^<]{1,20})</ErrorInfo>", body)), b"none").decode("latin-1")
        failed = b"<ExecutableErr>true" in body
        if code != "1" or failed or not job.arrived:
            c = job.chosen
            self.note("the printer ended the scan with code %s%s, %s. Settings: %s, %s dpi, %s, quality %s" % (
                code, " and an error" if failed else "",
                "after sending pages" if job.arrived else "after asking to send, but nothing arrived" if job.asked
                else "without scanning", c["scanColor"], c["scanResolution"], c["scanGlassSize"], c["scanJpgQuality"]),
                "error")
        return code

    def upload(self, target, f, size):
        """Keep an uploaded scan until the printer says what to do with it."""
        job = self.jobs.get(parse_qs(urlsplit(target).query).get("job", [""])[0])
        if job is None or job.state != "open":
            return False
        f.seek(0)
        head = f.read(4096)
        start = head.find(b"\r\n\r\n") + 4
        size -= start + len("\r\n--%s--\r\n" % BOUNDARY)
        if start < 4 or b'name="file"' not in head[:start] or size <= 0:
            self.note("the scan arrived damaged", "error")
            return True
        f.seek(start)
        data = f.read(size)
        with job.lock:
            if job.state != "open":
                return False
            job.arrived = True
            if (job.document.size if job.document else 0) + sum(map(len, job.whole)) + size > MAX_DOCUMENT:
                job.remark = "Too large, last pages not added"
                self.note("%s is too large, the last pages were not added" % job.name, "error")
                return True
            try:
                if job.document is None:
                    raise ValueError("no PDF library")
                batch = documents.Batch(data)
            except ValueError as e:
                job.whole.append(data)
                self.note("%s will be sent as it is: %s" % (job.name, e))
                return True
            if job.adding != "backs":
                job.document.add(batch)
                return True
            job.adding = "more"
            try:
                job.document.add_backs(batch)
            except ValueError:
                # guessing the order would shuffle the document
                job.remark = "%d fronts but %d backs: not added" % (job.document.fronts, batch.count)
                self.note("%s: %s" % (job.name, job.remark), "error")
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
                try:
                    xml = menu.answer(target, kept)
                except Exception as e:
                    # a dropped connection would only show as "03" on the printer
                    menu.note("internal error at %s: %r" % (urlsplit(target).path, e), "error")
                    xml = message_screen("Bridge error", "Look at Activity in the web page of the bridge.",
                                         "/service/list/backindex/?service=onenote")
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
