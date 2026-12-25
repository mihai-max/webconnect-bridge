"""Sorting a pile with AI, against stand-ins for Claude and an OpenAI-compatible service."""
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

import test_bridge as t
import test_paperless as q

app, sorter = t.app, t.app.sorter
KEY = "sk-test-0123456789"


def documents(*groups):
    return json.dumps({"documents": [{"title": title, "pages": pages} for title, pages in groups]})


class AI(q.Server):
    """Both protocols; answers with `reply` and remembers what it was asked."""
    asked = []
    reply = ""
    stop = "end_turn"
    status = 200

    def key(self):
        return self.headers.get("x-api-key") or self.headers.get("Authorization", "").removeprefix("Bearer ")

    def fail(self, code, text):
        self.answer(json.dumps({"type": "error", "error": {"type": "x", "message": text}}).encode(), code=code)

    def do_GET(self):
        if self.key() != KEY:
            return self.fail(401, "bad key")
        if self.path == "/v1/models":
            return self.answer(b'{"data": [{"id": "some-model"}, {"id": "local:latest"}]}')
        if self.path.split("?")[0] == "/v1/models/" + sorter.CLAUDE_MODEL:
            return self.answer(json.dumps({"id": sorter.CLAUDE_MODEL, "type": "model", "display_name": "x",
                                           "created_at": "2026-01-01T00:00:00Z"}).encode())
        self.fail(404, "no such model")

    def do_POST(self):
        body = json.loads(self.body())
        type(self).asked.append((self.path, self.key(), body, self.headers.get("anthropic-beta", "")))
        if self.status != 200:
            return self.fail(self.status, "it went wrong")
        if self.path.startswith("/v1/chat/completions"):
            return self.answer(json.dumps({"choices": [{"finish_reason": "stop" if self.stop == "end_turn" else "length",
                                                        "message": {"content": self.reply}}]}).encode())
        events = [("message_start", {"message": {"id": "m", "type": "message", "role": "assistant", "content": [],
                                                 "model": body["model"], "stop_reason": None, "stop_sequence": None,
                                                 "usage": {"input_tokens": 1, "output_tokens": 1}}}),
                  ("content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}}),
                  ("content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": self.reply}}),
                  ("content_block_stop", {"index": 0}),
                  ("message_delta", {"delta": {"stop_reason": self.stop, "stop_sequence": None},
                                     "usage": {"output_tokens": 9}}),
                  ("message_stop", {})]
        self.answer("".join("event: %s\ndata: %s\n\n" % (n, json.dumps({"type": n, **d})) for n, d in events).encode(),
                    "text/event-stream")


class Check(unittest.TestCase):
    def test_good_answers(self):
        self.assertEqual(sorter.check(documents(("B", [3]), ("A\n b ", [2, 1])), 3), [("A b", [1, 0]), ("B", [2])])
        self.assertEqual(len(sorter.check(documents(("x" * 500, [1])), 1)[0][0]), sorter.MAX_TITLE)

    def test_bad_answers(self):
        for answer in ("", "x", "[]", "{}", '{"documents": 1}', '{"documents": [{"title": "a", "pages": ["1"]}]}',
                       '{"documents": [{"title": 1, "pages": [1, 2]}]}',
                       documents(("a", [1])), documents(("a", [1, 2, 3])), documents(("a", [1, 2]), ("b", [2])),
                       documents(("a", [0, 1])), documents(), documents(("a", []))):
            with self.assertRaises(sorter.SortError, msg=answer):
                sorter.check(answer, 2)

    def test_limits(self):
        s = sorter.Settings("openai", "", "m", "http://127.0.0.1:1")
        for texts, message in ((["x"] * 301, "More than"), (["", " "], "No text")):
            with self.assertRaisesRegex(sorter.SortError, message):
                sorter.sort(s, texts)


class SortPiles(q.ScanToPaperless):
    """Runs on the printer and Paperless stand-ins of the other test."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.ai = ThreadingHTTPServer(("127.0.0.1", 0), AI)
        cls.ai.daemon_threads = True
        threading.Thread(target=cls.ai.serve_forever, daemon=True).start()
        cls.ai_url = "http://127.0.0.1:%d/v1" % cls.ai.server_address[1]

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        cls.ai.shutdown()
        cls.ai.server_close()

    def setUp(self):
        super().setUp()
        AI.asked, AI.reply, AI.stop, AI.status = [], "", "end_turn", 200
        mock.patch.dict("os.environ", ANTHROPIC_BASE_URL=self.ai_url.removesuffix("/v1")).start()
        # the SDK waits between retries; the number of retries is not under test
        mock.patch("anthropic._base_client.BaseClient._calculate_retry_timeout", lambda *a, **k: 0).start()
        mock.patch.object(app.paperless.documents, "text_of",
                          lambda data, i, turn: "text of width %d" % self.width(data, i)).start()
        self.use("anthropic")

    def use(self, provider):
        app.save_cfg({"ai_provider": provider, "ai_key": KEY, "ai_model": "" if provider == "anthropic" else "some-model",
                      "ai_url": "" if provider == "anthropic" else self.ai_url})

    def test_sorted_with_claude(self):
        AI.reply = documents(("Rechnung Müller", [4, 1]), ("Brief", [2, 3]))
        self.turns = {200: 180}
        p = q.Printer(self)
        end = p.scan(self.document(4), pages="sort")
        self.assertIn("Sort into documents", p.question)
        self.assertIn("Sent to Paperless as 2 documents. 1 page turned upright.", end)
        self.assertEqual([w for _, w in self.sent()], [[203, 200], [201, 202]])
        self.assertEqual(q.PaperlessServer.titles, ["Rechnung Müller", "Brief"])
        (path, key, body, beta), = AI.asked
        self.assertEqual((path.split("?")[0], key, body["model"]), ("/v1/messages", KEY, "claude-opus-5-6"))
        self.assertIn('<page number="4">\ntext of width 203\n</page>', body["messages"][0]["content"])
        self.assertEqual((body["fallbacks"], body["output_config"]["effort"]), ("default", "medium"))
        self.assertIn("server-side-fallback-2026-07-01", beta)

    def test_sorted_with_a_compatible_service(self):
        self.use("openai")
        AI.reply = documents(("A", [1, 2]), ("B", [3]))
        self.assertIn("as 2 documents", q.Printer(self).scan(self.document(3), pages="sort"))
        self.assertEqual([w for _, w in self.sent()], [[200, 201], [202]])
        path, key, body, _ = AI.asked[0]
        self.assertEqual((path, key, body["model"]), ("/v1/chat/completions", KEY, "some-model"))

    def test_older_model_gets_no_new_options(self):
        app.save_cfg({"ai_model": "claude-haiku-4-5"})
        AI.reply = documents(("A", [1, 2]))
        q.Printer(self).scan(self.document(2), pages="sort")
        self.assertNotIn("fallbacks", AI.asked[0][2])
        self.assertNotIn("effort", AI.asked[0][2]["output_config"])

    def test_pages_are_never_lost(self):
        """Any trouble with the AI sends the whole pile as one document."""
        whole = documents(("A", [1, 2, 3]))
        for provider in ("anthropic", "openai"):
            self.use(provider)
            for reply, stop, status in ((documents(("A", [1, 2])), "end_turn", 200), ("nonsense", "end_turn", 200),
                                        (whole, "refusal", 200), (whole, "max_tokens", 200), (whole, "end_turn", 401),
                                        (whole, "end_turn", 429), (whole, "end_turn", 500)):
                AI.reply, AI.stop, AI.status, q.PaperlessServer.documents = reply, stop, status, []
                end = q.Printer(self).scan(self.document(3), pages="sort")
                self.assertIn("Sent to Paperless. The pages could not be sorted.", end, (provider, stop, status))
                self.assertEqual([w for _, w in self.sent()], [[200, 201, 202]])

    def test_one_page_needs_no_ai(self):
        self.assertIn("Sent to Paperless.", q.Printer(self).scan(self.document(1), pages="sort"))
        self.assertEqual(AI.asked, [])

    def test_not_offered_when_off(self):
        self.use("")
        p = q.Printer(self)
        p.start()
        self.assertNotIn("Sort into documents", p.question)
        self.assertEqual(AI.asked, [])

    def test_printer_is_released_while_sorting(self):
        AI.reply = documents(("A", [1]), ("B", [2]))
        gate = threading.Event()
        real = sorter.sort
        mock.patch.object(sorter, "sort", lambda *a: gate.wait(20) and real(*a)).start()
        wait = threading.Event.wait
        mock.patch.object(threading.Event, "wait", lambda e, s=None: wait(e, 0.02 if s == 3 else s)).start()
        self.assertIn("goes on without the printer", q.Printer(self).scan(self.document(2), pages="sort"))
        gate.set()
        self.assertTrue(t.wait_for(lambda: len(q.PaperlessServer.documents) == 2, 5))

    def test_ai_settings(self):
        self.use("")

        def save(**form):
            r = self.req("POST", "/ai", form)
            return r.status, json.loads(r.body).get("error", "")
        self.assertIn("Enter the API key", save(provider="anthropic")[1])
        self.assertIn("Enter the API key", save(provider="openai", model="x")[1])
        self.assertIn("refused the API key", save(provider="anthropic", key="wrong-key-1")[1])
        self.assertIn("no Claude model called nope", save(provider="anthropic", key=KEY, model="nope")[1])
        self.assertIn("Choose", save(provider="x")[1])
        self.assertIn("name of the model", save(provider="openai", key=KEY, url=self.ai_url)[1])
        self.assertIn("no model called", save(provider="openai", key=KEY, url=self.ai_url, model="gone")[1])
        self.assertIn("cannot be reached", save(provider="openai", key=KEY, url="http://127.0.0.1:1", model="m")[1])
        self.assertIn("Enter an address", save(provider="openai", key=KEY, url="ftp://x", model="m")[1])
        self.assertIn("unexpected", save(provider="anthropic", key="abc\r\nX-Y: z")[1])
        self.assertEqual(app.ai_settings().provider, "")
        self.assertEqual(save(provider="openai", key=KEY, url=self.ai_url + "/", model="local"), (200, ""))
        self.assertEqual(save(provider="openai", url=self.ai_url, model="some-model"), (200, ""))   # key is kept
        self.assertEqual(app.ai_settings(), sorter.Settings("openai", KEY, "some-model", self.ai_url))
        # but it never goes to another service or address, and is never shown
        AI.asked = []
        self.assertIn("refused", save(provider="openai", url=self.ai_url.replace("127.0.0.1", "localhost"), model="m")[1])
        self.assertIn("Enter the API key", save(provider="anthropic")[1])
        self.assertNotIn(KEY.encode(), self.req("GET", "/status.json").body)
        self.assertEqual(save(provider="anthropic", key=KEY), (200, ""))
        self.assertEqual(app.ai_settings().model, "claude-opus-5-6")
        self.assertEqual(save(provider=""), (200, ""))
        self.assertFalse(sorter.enabled(app.ai_settings()))


# the inherited tests already run in test_paperless
for name in dir(q.ScanToPaperless):
    if name.startswith("test_") and name not in vars(SortPiles):
        setattr(SortPiles, name, None)
del name
