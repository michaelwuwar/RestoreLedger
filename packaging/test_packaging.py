"""Inspect the actual release archives, including the embedded web tarball."""
import ast
import hashlib
import io
import json
import sys
import tarfile
import unittest
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import build


class PackageTests(unittest.TestCase):
    def unpack(self, body, mode):
        files = {}
        seen = set()
        with tarfile.open(fileobj=io.BytesIO(body), mode=mode) as tar:
            for m in tar:
                self.assertTrue(m.name.startswith("./"))
                key = m.name[2:]
                self.assertNotIn(key, seen)
                seen.add(key)
                self.assertNotIn("..", PurePosixPath(key).parts)
                self.assertFalse(PurePosixPath(key).is_absolute())
                self.assertEqual((m.uid, m.gid), (0, 0))
                self.assertNotRegex(key.lower(), r"(\.so($|\.)|\.py[co]$|__pycache__|\.elf$|\.dll$|\.exe$)")
                if m.isdir():
                    self.assertEqual(m.mode, 0o755)
                    continue
                self.assertTrue(m.isfile())
                data = tar.extractfile(m).read()
                self.assertNotIn(b"\x7fELF", data)
                if key != "" and not key.endswith("/webui.bz2"):
                    data.decode("utf-8")
                    self.assertNotIn(b"\r", data, key)
                    self.assertNotIn(b"\0", data, key)
                executable = key in ("preinst", "postinst", "prerm", "postrm") or key.endswith(".py")
                mode_expected = 0o600 if key.endswith("/roots.json") else 0o644
                self.assertEqual(m.mode, 0o755 if executable else mode_expected, key)
                if executable:
                    self.assertTrue(data.startswith(b"#!") and data.endswith(b"\n"))
                files[key] = data
        return files

    def verify(self, app, platform, arch):
        path = ROOT / "dist" / f"{app}_1.0.0_{platform}.deb"
        raw = path.read_bytes()
        self.assertEqual(path.with_suffix(".deb.sha256").read_text(),
                         hashlib.sha256(raw).hexdigest() + "  " + path.name + "\n")
        stream = io.BytesIO(raw)
        self.assertEqual(stream.read(8), b"!<arch>\n")
        parts = {}
        for name in ("debian-binary", "control.tar.xz", "data.tar.xz"):
            header = stream.read(60)
            self.assertEqual(header[:16].strip().decode(), name)
            self.assertEqual(header[58:], b"\x60\n")
            size = int(header[48:58])
            parts[name] = stream.read(size)
            self.assertEqual(len(parts[name]), size)
            if size % 2:
                self.assertEqual(stream.read(1), b"\n")
        self.assertFalse(stream.read())
        self.assertEqual(parts["debian-binary"], b"2.0\n")
        ctrl = self.unpack(parts["control.tar.xz"], "r:xz")
        files = self.unpack(parts["data.tar.xz"], "r:xz")
        self.assertEqual(set(ctrl), {"control", "preinst", "postinst", "prerm", "postrm",
                                    "conffiles", "md5sums"})
        for key, body in ctrl.items():
            self.assertNotIn(b"bzip2", body)
            self.assertNotRegex(body, rb"@[A-Z_]+@")
        lines = ctrl["control"].decode().splitlines()
        for field in (f"Package: {app}", "Version: 1.0.0", f"Architecture: {arch}",
                      "Depends: systemd, python3 (>= 3.10)"):
            self.assertIn(field, lines)
        self.assertEqual(ctrl["md5sums"].decode().splitlines(), [
            hashlib.md5(files[name], usedforsecurity=False).hexdigest() + "  " + name
            for name in sorted(files)])
        base = "usr/local/" + app + "/"
        self.assertTrue(all(k.startswith(base) for k in files))
        self.assertEqual(ctrl["conffiles"].decode(), f"/{base}depends/etc/roots.json\n")
        data = {k[len(base):]: v for k, v in files.items()}
        self.assertEqual(json.loads(data["depends/etc/roots.json"]), [])
        config = json.loads(data["config.ini"])
        for field in ("id", "package", "system_id", "user"):
            self.assertEqual(config[field], app)
        self.assertEqual(config["path"], f"/{app}/")
        self.assertEqual(config["platform"], platform)
        self.assertEqual(config["help"], "https://michaelwuwar.github.io/portfolio/restoreledger/help/")
        self.assertEqual(config["version"], "1.0.0")
        self.assertIn(config["icon"][1:], data)
        for ext in ("service", "socket"):
            unit = data[f"init.d/{app}.{ext}"]
            self.assertIn(hashlib.sha256(unit).hexdigest().encode(), ctrl["postinst"])
            self.assertIn(f"/var/api/{app}.sock".encode(), unit)
        service = data[f"init.d/{app}.service"].decode()
        self.assertIn("User=" + app, service)
        self.assertIn("ProtectSystem=strict", service)
        self.assertIn(f"ExecStart=/usr/bin/python3 -IBX utf8 /{base}bin/restoreledger_server.py", service)
        self.assertEqual(data["bin/restoreledger_server.py"],
                         (ROOT / "app/restoreledger_server.py").read_text(encoding="utf-8").encode())
        assets = self.unpack(data["webui.bz2"], "r:bz2")
        self.assertEqual(set(assets), {"index.html", "app.js", "style.css", "restoreledger.svg", "sample.js"})
        for name, body in assets.items():
            self.assertEqual(data[name], body)
            self.assertEqual(body, (ROOT / "ui" / name).read_text(encoding="utf-8").encode())
        self.assertEqual(build.package(arch), raw)
        print(f"{app}: {len(ctrl)} control, {len(files)} payload, {len(assets)} web assets, reproducible")

    def test_amd64(self):
        self.verify("restoreledger", "x86_64", "amd64")

    def test_arm64(self):
        self.verify("restoreledger-arm64", "aarch64", "arm64")

    def test_python310_grammar(self):
        for folder in ("app", "tests", "packaging"):
            for path in (ROOT / folder).glob("*.py"):
                ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 10))

    def test_policy_and_help(self):
        site = ROOT / "site/restoreledger"
        ui = (ROOT / "ui/index.html").read_text(encoding="utf-8")
        self.assertIn("https://michaelwuwar.github.io/portfolio/restoreledger/privacy/", ui)
        for text in (ui, (site / "privacy/index.html").read_text(encoding="utf-8")):
            for clause in ("Retention Period", "User Rights", "Security Measures",
                           "Third-Party Sharing", "Deletion Channel"):
                self.assertIn(clause, text)
        self.assertIn("roots.json", (site / "help/index.html").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
