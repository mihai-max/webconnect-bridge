"""Recording of decrypted printer traffic, for working out how Web Connect talks.

Everything stays in memory: a recording holds scans and account tokens, so it is never
written to disk, ends by itself, and is gone after a restart.
"""
import io
import re
import threading
import time
import zipfile
import zlib
from datetime import datetime, timezone

RECORD_SECONDS = 15 * 60
MAX_BYTES = 64 << 20
MAX_TEXT = 64 << 10         # longest text body shown in the readable version
MAX_CONNECTIONS = 500


class Recorder:
    def __init__(self):
        self.lock = threading.Lock()
        self.until = 0
        self.conns = []
        self.bytes = 0
        self.full = False

    @property
    def on(self):
        return time.monotonic() < self.until

    def start(self):
        self.until = time.monotonic() + RECORD_SECONDS

    def stop(self):
        self.until = 0

    def clear(self):
        with self.lock:
            self.conns, self.bytes, self.full = [], 0, False

    def open(self, url):
        """A new connection to record into, or None while recording is off."""
        with self.lock:
            if not self.on:
                return None
            if len(self.conns) >= MAX_CONNECTIONS:
                self.full = True
                return None
            conn = {"url": url, "at": time.time(), "bytes_up": bytearray(), "bytes_down": bytearray(),
                    "cut": False}
            self.conns.append(conn)
            return conn

    def add(self, conn, key, data):
        if conn is None:
            return
        with self.lock:
            if not self.on or not any(c is conn for c in self.conns):
                conn["cut"] = True
            elif self.bytes + len(data) > MAX_BYTES:
                conn["cut"] = self.full = True
            elif not conn["cut"]:
                conn[key] += data
                self.bytes += len(data)

    def snapshot(self):
        with self.lock:
            return [{**c, "bytes_up": bytes(c["bytes_up"]), "bytes_down": bytes(c["bytes_down"])}
                    for c in self.conns]

    def status(self):
        return {"on": self.on, "seconds_left": max(0, int(self.until - time.monotonic())),
                "connections": len(self.conns), "bytes": self.bytes, "full": self.full}

    def text(self):
        """Readable version with recognised secrets hidden."""
        out = ["Decrypted traffic between the printer and the internet, times in UTC.",
               "Logins and email addresses are hidden where they were recognised. Read it through",
               "before you share it: account names, file names and document text can still be in here.", ""]
        conns = self.snapshot()
        if not conns:
            out.append("Nothing recorded yet.")
        for i, c in enumerate(conns, 1):
            at = datetime.fromtimestamp(c["at"], timezone.utc).strftime("%H:%M:%S")
            out.append("=" * 78)
            out.append("Connection %d  %s  %s%s" % (i, at, redact(c["url"]), "  (incomplete)" if c["cut"] else ""))
            for title, key in (("PRINTER SENT", "bytes_up"), ("SERVER ANSWERED", "bytes_down")):
                for message in messages(c[key], key == "bytes_down"):
                    out += ["", "--- %s" % title, message]
            out.append("")
        return "\n".join(out) + "\n"

    def zip(self):
        """The untouched bytes of every connection."""
        f = io.BytesIO()
        with zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("README.txt", "Unfiltered recording. It contains account logins and scans: do not share it.\n")
            for i, c in enumerate(self.snapshot(), 1):
                host = re.sub(r"[^A-Za-z0-9.-]", "_", c["url"].split("//")[-1].split("/")[0])[:80]
                z.writestr("%03d-%s-sent.bin" % (i, host), c["bytes_up"])
                z.writestr("%03d-%s-received.bin" % (i, host), c["bytes_down"])
        return f.getvalue()


# --------------------------------------------------------------- secrets -----
# Every repeat is bounded and starts at the edge of a word, so odd input stays fast.
KEY = (r"(?<![\w.:-])[\w.:-]{0,60}(?:token|secret|passw|pwd|session|auth|signature|credential|cookie|api[_-]?key|"
       r"mibkey|albumid|access[_-]?key|private[_-]?key|(?<![a-z])(?:pin|sig|sid|jwt)(?![a-z]))[\w.:-]{0,60}")
RULES = [re.compile(p, re.I) for p in (
    r"^(?P<a>" + KEY + r":[ \t]*)(?P<v>[^\r\n]+)",                                      # header
    r"(?P<a>\"" + KEY + r"\"\s*:\s*\")(?P<v>(?:\\.|[^\"\\])+)",                         # JSON text
    r"(?P<a>\"" + KEY + r"\"\s*:\s*)(?P<v>-?\d[\d.]*)",                                 # JSON number
    r"(?P<a><(?P<t>" + KEY + r")(?:\s[^<>]{0,400})?>\s{0,20}(?:<!\[CDATA\[)?)(?P<v>[^<\]]+)",      # XML
    r"(?P<a>name=\"" + KEY + r"\"[^\r\n]{0,300}(?:\r?\n[^\r\n]{1,300}){0,6}\r?\n\r?\n)(?P<v>[^\r\n]+)",  # form part
    r"(?P<a>" + KEY + r"=[\"']?)(?P<v>[^&\s\"'<>;,]+)",                     # query, form, attribute
    r"(?P<a>dbMibKey(?:%3A|:|=))(?P<v>[^&\s\"'<>;,]+)",                                  # the printer's account code
    r"(?P<a><Value>)(?P<v>[^\s<]{32,})(?=<)",
    r"(?P<a><HexValue>|Serio/[^\r\n]{0,80}\) )(?P<v>[0-9a-f]{12})\b",                     # hardware address
    r"(?P<a>\b(?:Bearer|Basic|OAuth)\s+)(?P<v>[\w.~+/=-]{8,})",
    r"(?P<a>)(?P<v>(?<![\w-])eyJ[\w-]{1,4000}\.[\w-]{1,8000}\.[\w-]*)",                                       # JWT anywhere
)]
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}(?:@|%40)[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}")


def redact(text):
    def hide(m):
        v = m.group("v")
        return m.group("a") + (v if v.startswith("[hidden") else "[hidden, %d characters]" % len(v))
    for rule in RULES:
        text = re.sub(rule.pattern, hide, text, flags=rule.flags | re.M)
    return EMAIL.sub("[email hidden]", text)


# ------------------------------------------------------------------ http -----
def messages(data, response):
    """Readable form of each HTTP message in one direction of a connection."""
    out, pos = [], 0
    while pos < len(data):
        end = data.find(b"\r\n\r\n", pos)
        head = data[pos:end if end >= 0 else pos]
        first = head.split(b"\r\n")[0]
        ok = re.match(rb"HTTP/1\.[01] \d{3}" if response else rb"[A-Z]+ \S+ HTTP/1\.[01]$", first)
        if end < 0 or not ok:
            out.append(body_text(data[pos:], ""))
            break
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            k, _, v = line.decode("latin-1").partition(":")
            headers[k.strip().lower()] = v.strip()
        pos = end + 4
        body, pos = read_body(data, pos, headers, first, response)
        text = redact(printable(head.decode("latin-1").replace("\r\n", "\n")))
        if body:
            if headers.get("content-encoding", "").lower() in ("gzip", "deflate"):
                body = inflate(body)
            text += "\n\n" + body_text(body, headers.get("content-type", ""))
        out.append(text)
    return out


def read_body(data, pos, headers, first, response):
    if response and re.match(rb"HTTP/1\.[01] (1\d\d|204|304)", first):
        return b"", pos
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = bytearray()
        while True:
            eol = data.find(b"\r\n", pos)
            m = re.match(rb"\s*([0-9A-Fa-f]{1,8})\s*(?:;.*)?$", data[pos:eol]) if eol >= 0 else None
            if not m:
                return bytes(body), len(data)
            size = int(m.group(1), 16)
            pos = eol + 2
            if not size:
                end = data.find(b"\r\n", pos)           # no trailers in practice
                return bytes(body), end + 2 if end >= 0 else len(data)
            body += data[pos:pos + size]
            pos += size + 2
    length = headers.get("content-length", "")
    if re.fullmatch(r"[0-9]{1,12}", length):
        end = min(len(data), pos + int(length))
        return data[pos:end], end
    return (data[pos:], len(data)) if response else (b"", pos)


def inflate(body):
    for wbits in (47, -15):
        try:
            return zlib.decompressobj(wbits).decompress(body, 1 << 20)
        except zlib.error:
            pass
    return body


def printable(text):
    return "".join(ch if ch.isprintable() or ch in "\n\t" else "?" for ch in text)


KINDS = ((b"\xff\xd8\xff", "JPEG"), (b"%PDF", "PDF"), (b"\x89PNG", "PNG"), (b"II*\0", "TIFF"),
         (b"MM\0*", "TIFF"), (b"PK\x03\x04", "ZIP"), (b"GIF8", "GIF"))


def body_text(body, ctype):
    m = re.search(r'boundary="?([^";]+)', ctype, re.I)
    if m:
        parts = body.split(b"--" + m.group(1).encode("latin-1", "replace"))
        shown = []
        for part in parts[1:201]:
            if part.startswith(b"--"):
                break
            head, sep, content = part.strip(b"\r\n").partition(b"\r\n\r\n")
            if not sep:
                shown.append(plain(part))
                continue
            text = plain(content)
            # header and value together, so that a secret field is recognised by its name
            shown.append(redact(printable(head.decode("latin-1").replace("\r\n", "\n")) + "\n\n" + text))
        if shown:
            return "\n[form part]\n".join([""] + shown).strip("\n")
    return plain(body)


def plain(body):
    kind = next((k for magic, k in KINDS if body.startswith(magic)), "")
    if not kind:
        try:
            text = body.decode("utf-8")
            if sum(not (ch.isprintable() or ch in "\r\n\t\ufeff") for ch in text[:4096]) <= len(text[:4096]) // 50:
                more = len(text) - MAX_TEXT
                text = redact(printable(text[:MAX_TEXT].replace("\r\n", "\n")))
                return text + ("\n[%d more characters]" % more if more > 0 else "")
        except UnicodeDecodeError:
            pass
    return "[%s, %d bytes, starts with %s]" % (kind or "binary data", len(body), body[:32].hex(" "))
