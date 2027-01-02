import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

from src.ctlogs import Ctlogs, CtlogsError


class _Handler(BaseHTTPRequestHandler):
    calls = []
    headers = []
    responses = []

    def do_GET(self):
        _Handler.calls.append(urlparse(self.path))
        _Handler.headers.append({k: v for k,v in self.headers.items()})
        status, body = _Handler.responses.pop(0) if _Handler.responses else (200, {"rows": [], "has_next": False, "next_cursor": ""})
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *a):
        pass


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}/v1"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        _Handler.calls = []
        _Handler.responses = []

    def test_anonymous_has_no_key_and_key_is_added(self):
        Ctlogs(base_url=self.base).domain("example.com")
        self.assertEqual(_Handler.calls[0].path, "/v1/domain/example.com")
        self.assertNotIn("key", parse_qs(_Handler.calls[0].query))
        Ctlogs(api_key="ctl_x", base_url=self.base).domain("example.com")
        self.assertEqual(_Handler.headers[1]["Authorization"], "Bearer ctl_x")

    def test_org_uses_q_and_after(self):
        Ctlogs(base_url=self.base).org("PayPal, Inc.", after="CUR")
        q = parse_qs(_Handler.calls[0].query)
        self.assertEqual(_Handler.calls[0].path, "/v1/org")
        self.assertEqual(q["q"], ["PayPal, Inc."])
        self.assertEqual(q["after"], ["CUR"])

    def test_http_error_raises_ctlogs_error(self):
        _Handler.responses = [(429, {"error": "quota exhausted"})]
        with self.assertRaises(CtlogsError) as cm:
            Ctlogs(base_url=self.base).serial("0624d0ab")
        self.assertEqual(cm.exception.status, 429)
        self.assertEqual(str(cm.exception), "quota exhausted")

    def test_search_all_follows_cursor(self):
        _Handler.responses = [
            (200, {"rows": [{"id": "a"}], "has_next": True, "next_cursor": "C2"}),
            (200, {"rows": [{"id": "b"}], "has_next": False, "next_cursor": ""}),
        ]
        ids = [r["id"] for r in Ctlogs(base_url=self.base).search_all("domain", "example.com")]
        self.assertEqual(ids, ["a", "b"])
        self.assertEqual(parse_qs(_Handler.calls[1].query)["after"], ["C2"])

    def test_cert_and_blob_url(self):
        _Handler.responses = [(200, {"id": "j"})]
        c = Ctlogs(base_url=self.base)
        c.cert("000000b50624d0ab311558780b7d5213b9631831")
        self.assertTrue(_Handler.calls[0].path.endswith("/cert/000000b50624d0ab311558780b7d5213b9631831"))
        url = c.cert_blob_url("00ab", "final.der")
        self.assertIn("/cert/00ab/final.der", url)
        with self.assertRaises(ValueError):
            c.cert_blob_url("00ab", "bogus")


if __name__ == "__main__":
    unittest.main()
