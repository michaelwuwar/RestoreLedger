import csv
import hashlib
import http.client
import io
import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import restoreledger_server as rl

HEADER = ",".join(rl.FIELDS) + "\n"


class RestoreTests(unittest.TestCase):
    def test_synthetic_buckets(self):
        manifest, report = rl.sample()
        self.assertEqual(report["counts"], dict.fromkeys(rl.LABELS, 1))
        results = {r["object_key"]: r["status"] for r in report["rows"]}
        self.assertEqual(results["archive.zip"], "SIZE_ONLY_UNVERIFIED")
        self.assertEqual(results["silent.bin"], "HASH_MISMATCH")
        self.assertEqual(results["照片/春 日.jpg"], "VERIFIED_HASH")
        self.assertEqual(len(rl.parse_manifest("\ufeff" + manifest)), 5)

    def test_bad_keys_and_rows(self):
        for row in ["../x,0,,", "a/../x,0,,", "/etc/passwd,0,,", "C:/x,0,,",
                    "a\\b,0,,", "./x,0,,", "a//x,0,,", "x,0,,\nx,1,,", "x,-1,,",
                    "x,0,bad,", "x,0", "a\x00x,0,,", '"unclosed,0,,']:
            with self.subTest(row=row), self.assertRaises((ValueError, csv.Error)):
                rl.parse_manifest(HEADER + row)
        with self.assertRaises(ValueError):
            rl.audit({"safe": "/tmp"}, "../tmp", HEADER)

    def test_whitelist(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "roots.json"
            for path in ["/", "/a/../b", "//tmp", "relative", "/a/./b"]:
                p.write_text(json.dumps([dict(id="docs", path=path)]))
                with self.assertRaises(ValueError):
                    rl.load_roots(p)
            p.write_text('[{"id":"docs","path":"/volume1/docs"}]')
            self.assertEqual(rl.load_roots(p), {"docs": "/volume1/docs"})

    def test_exports(self):
        report = rl.reconcile("测试", rl.parse_manifest(HEADER + '"=x,<script>",4,,@bad\n'), {})
        self.assertEqual(json.loads(rl.export(report, "json")), report)
        page = rl.export(report, "html").decode()
        self.assertIn("恢复对账报告 / Restore audit", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)
        row, = csv.DictReader(io.StringIO(rl.export(report, "csv").decode("utf-8-sig")))
        self.assertEqual(row["object_key"], "'=x,<script>")
        self.assertEqual(row["etag"], "'@bad")
        self.assertEqual(row["status"], "MISSING_IN_RESTORE")

    def test_session(self):
        h = http.client.HTTPMessage()
        h["X-Csrf-Token"] = "ok"
        self.assertFalse(rl.authorized(h))
        h["Cookie"] = "TMSESSNAME=x; X-Csrf-Token=ok"
        self.assertTrue(rl.authorized(h))
        h["Sec-Fetch-Site"] = "cross-site"
        self.assertFalse(rl.authorized(h))
        del h["Sec-Fetch-Site"]
        h["Cookie"] = "TMSESSNAME=y"
        self.assertFalse(rl.authorized(h))
        del h["Cookie"]
        h["Cookie"] = "TMSESSNAME=x; X-Csrf-Token=bad"
        self.assertFalse(rl.authorized(h))


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux NAS descriptor operations")
class LinuxTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "restore"
        self.root.mkdir()
        self.roots = {"docs": str(self.root)}

    def test_read_only_scan(self):
        (self.root / "照片").mkdir()
        files = {"照片/春 日.jpg": b"good", "silent.bin": b"oops", "archive.zip": b"123456",
                 "notes.txt": b"short", "extra.txt": b"+"}
        for name, data in files.items():
            (self.root / name).write_bytes(data)
        manifest, sample = rl.sample()
        stats = {p: rl.identity(p.stat()) for p in self.root.rglob("*")}
        report = rl.audit(self.roots, "docs", manifest)
        self.assertEqual(report["rows"], sample["rows"])
        self.assertEqual(stats, {p: rl.identity(p.stat()) for p in self.root.rglob("*")})

    def test_symlinks_and_fifo(self):
        secret = self.base / "secret"
        secret.write_bytes(b"secret")
        (self.root / "leak").symlink_to(secret)
        (self.root / "dir").symlink_to(self.base)
        os.mkfifo(self.root / "pipe")
        report = rl.audit(self.roots, "docs", HEADER + "leak,6,,\ndir/secret,6,,")
        self.assertEqual(report["skipped"], 3)
        self.assertEqual(report["counts"]["MISSING_IN_RESTORE"], 2)
        self.assertEqual(len(report["rows"]), 2)
        for end in ("dir", "dir/restore"):
            with self.assertRaises(OSError):
                rl.scan(str(self.root / end), {})

    def test_empty_and_quoted(self):
        (self.root / "a, b").touch()
        digest = hashlib.sha256(b"").hexdigest().upper()
        r = rl.audit(self.roots, "docs", HEADER + f'"a, b",0,{digest},')
        self.assertEqual(r["counts"]["VERIFIED_HASH"], 1)

    def test_proxy(self):
        import threading
        path = str(self.base / "api.sock")
        with rl.socketserver.UnixStreamServer(path, rl.Handler) as server:
            server.roots = self.roots
            server.app = "restoreledger-arm64"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                self.requests(path, server.app)
            finally:
                server.shutdown()
                thread.join()

    def requests(self, path, app):
        def call(route, body=None, token="ok"):
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(15)
                client.connect(path)
                conn = http.client.HTTPConnection("localhost")
                conn.sock = client
                conn.request("GET" if body is None else "POST", route, body, {
                    "X-Csrf-Token": token, "Cookie": "TMSESSNAME=abc; X-Csrf-Token=ok",
                    "Content-Type": "application/json"})
                reply = conn.getresponse()
                return reply.status, json.loads(reply.read())
        prefix = "/v2/proxy/" + app
        self.assertEqual(call(prefix + "/api/roots"), (200, {"roots": ["docs"]}))
        self.assertEqual(call("/api/roots", token="bad")[0], 403)
        self.assertEqual(call("/v2/proxy/wrong/api/roots")[0], 404)
        self.assertEqual(call("/api/audit", '{"root":"../"}')[0], 400)
        code, data = call(prefix + "/api/audit", json.dumps(dict(root="docs", manifest=HEADER+"x,0,,")))
        self.assertEqual(code, 200)
        self.assertEqual(data["report"]["counts"]["MISSING_IN_RESTORE"], 1)
        for fmt in ("html", "csv"):
            self.assertIn("MISSING_IN_RESTORE", data[fmt])

    @unittest.skipUnless(os.environ.get("RESTORELEDGER_ISOLATED") == "1", "private /var/api required")
    def test_activation(self):
        config = self.base / "roots.json"
        config.write_text(json.dumps([dict(id="docs", path=str(self.root))]))
        for app in ("restoreledger", "restoreledger-arm64"):
            path = "/var/api/" + app + ".sock"
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(path)
                listener.listen()
                pid = os.fork()
                if not pid:
                    os.dup2(listener.fileno(), 3)
                    os.set_inheritable(3, True)
                    os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS="1")
                    os.execl("/usr/bin/python3", "python3", "-IBX", "utf8", rl.__file__,
                             "--socket", path, "--roots-file", str(config))
                try:
                    self.requests(path, app)
                finally:
                    os.kill(pid, 15)
                    os.waitpid(pid, 0)
                    os.unlink(path)
