"""Work on scanned PDFs: put pages in order, turn them upright, split them.

Pages are never re-encoded, only rearranged and marked with a rotation.
"""
import io
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

try:
    from pypdf import PdfReader, PdfWriter
except ImportError:             # scans are then sent as they are, without any questions
    PdfReader = PdfWriter = None

# Fewest confidently read words worth believing, and how much better one way up must read
# than the others. Upside-down text still yields false words, about a quarter as many.
ENOUGH, CLEARLY = 4, 2.5
POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="orientation")


def available():
    return PdfReader is not None


def tesseract(image, dpi, *options):
    data = io.BytesIO()
    image.save(data, "PNG")
    done = subprocess.run(["tesseract", "stdin", "stdout", "--dpi", str(dpi), *options],
                          input=data.getvalue(), capture_output=True, timeout=60,
                          env={"PATH": "/usr/local/bin:/usr/bin:/bin", "OMP_THREAD_LIMIT": "1"})
    return done.stdout.decode("utf-8", "replace")


def readable_words(image, dpi, turn):
    """Words recognised with confidence after turning the image clockwise."""
    if turn:
        image = image.rotate(-turn, expand=True)
    count = 0
    # mode 4 does not turn text by itself, unlike the default
    for line in tesseract(image, dpi, "--psm", "4", "-l", "eng", "tsv").splitlines()[1:]:
        cells = line.split("\t")
        if len(cells) == 12 and float(cells[10]) >= 75 and len(re.findall(r"[^\W\d_]", cells[11])) >= 3:
            count += 1
    return count


def upright_turn(image, dpi):
    """Clockwise turn that makes the text readable; 0 when that is unclear."""
    scores = {}
    for pair in ((0, 180), (90, 270)):
        for turn in pair:
            scores[turn] = readable_words(image, dpi, turn)
        best, second = sorted(scores, key=scores.get, reverse=True)[:2]
        if scores[best] >= ENOUGH and scores[best] >= CLEARLY * scores[second]:
            return best
    return 0


def look(page):
    """Clockwise turn for one scanned page."""
    images = [i.image for i in page.images]
    if not images:
        return 0
    image = max(images, key=lambda i: i.width * i.height)
    dpi = image.width / (float(page.mediabox.width) / 72)
    before, image = image.width, image.convert("L")
    image.thumbnail((2400, 2400))                       # about 200 dpi for A4
    return upright_turn(image, max(70, round(dpi * image.width / before)))


def turn_of(data, index):
    try:
        return look(PdfReader(io.BytesIO(data)).pages[index])
    except Exception:           # no tesseract, odd image, timeout: leave the page as it is
        return 0


class Batch:
    """The pages of one run of the scanner. Raises ValueError if the PDF is unreadable."""

    def __init__(self, data):
        self.data = data
        try:
            self.count = len(PdfReader(io.BytesIO(data)).pages)
        except Exception:       # pypdf raises many kinds for a damaged file
            raise ValueError("unreadable PDF") from None
        if not self.count:
            raise ValueError("empty PDF")
        self.turns = [POOL.submit(turn_of, data, i) for i in range(self.count)]


class Document:
    """Batches collected on the printer, in reading order."""

    def __init__(self):
        self.parts = []         # each a list of (batch, page index)
        self.can_add_backs = False
        self.size = 0

    @property
    def count(self):
        return sum(len(p) for p in self.parts)

    @property
    def fronts(self):
        return len(self.parts[-1]) if self.parts else 0

    def add(self, batch):
        self.parts.append([(batch, i) for i in range(batch.count)])
        self.size += len(batch.data)
        self.can_add_backs = True

    def add_backs(self, batch):
        """Back sides of the last part. The stack was turned over, so the last one came first."""
        if batch.count != self.fronts:
            raise ValueError("different number of pages")
        backs = [(batch, i) for i in reversed(range(batch.count))]
        self.parts[-1] = [page for pair in zip(self.parts[-1], backs) for page in pair]
        self.size += len(batch.data)
        self.can_add_backs = False

    def build(self, separate, wait=300):
        """The finished PDFs and the number of pages that were turned."""
        end = time.monotonic() + wait
        pages, turned = [p for part in self.parts for p in part], 0
        readers, turns = {}, []
        for batch, i in pages:
            try:
                turn = batch.turns[i].result(max(0, end - time.monotonic()))
            except FutureTimeout:
                turn = 0
            turns.append(turn)
            turned += bool(turn)
            readers.setdefault(id(batch), PdfReader(io.BytesIO(batch.data)))
        if len(self.parts) == 1 and len(readers) == 1 and not turned and (len(pages) == 1 or not separate):
            return [pages[0][0].data], 0                # nothing to change: the scan as it came
        out, writer = [], PdfWriter()
        for (batch, i), turn in zip(pages, turns):
            page = writer.add_page(readers[id(batch)].pages[i])
            if turn:
                page.rotation = turn
            if separate:
                out.append(finish(writer))
                writer = PdfWriter()
        return (out if separate else [finish(writer)]), turned


def finish(writer):
    data = io.BytesIO()
    writer.write(data)
    return data.getvalue()
