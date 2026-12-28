"""fetch() must survive flaky feeds: retry transient failures, never crash the sync.

Run: python -m unittest discover -s tests
"""
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import collect  # noqa: E402

BODY = b"evil.com\nbad.org\n"


class FetchTest(unittest.TestCase):
    def serve(self, *responses):
        """Serve (status, body, declared_length) in order, repeating the last one."""
        self.hits = 0
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                status, body, length = responses[min(test.hits, len(responses) - 1)]
                test.hits += 1
                self.send_response(status)
                self.send_header("Content-Length", str(length))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        sleeper = mock.patch("time.sleep")
        sleeper.start()
        self.addCleanup(sleeper.stop)
        return {"id": "t", "url": f"http://127.0.0.1:{server.server_port}/"}

    def test_truncated_body_is_retried(self):
        source = self.serve((200, BODY[:5], len(BODY)), (200, BODY, len(BODY)))
        _, text, status = collect.fetch(source, {"timeout_seconds": 5})
        self.assertEqual((text, status, self.hits), (BODY.decode(), 200, 2))

    def test_persistent_truncation_is_a_feed_error(self):
        source = self.serve((200, BODY[:5], len(BODY)))
        with self.assertRaisesRegex(collect.FeedError, "IncompleteRead"):
            collect.fetch(source, {"timeout_seconds": 5})
        self.assertEqual(self.hits, 3)

    def test_server_error_is_retried(self):
        source = self.serve((503, b"", 0), (200, BODY, len(BODY)))
        self.assertEqual(collect.fetch(source, {"timeout_seconds": 5})[1], BODY.decode())

    def test_not_found_is_not_retried(self):
        source = self.serve((404, b"", 0))
        with self.assertRaisesRegex(collect.FeedError, "404"):
            collect.fetch(source, {"timeout_seconds": 5})
        self.assertEqual(self.hits, 1)


if __name__ == "__main__":
    unittest.main()
