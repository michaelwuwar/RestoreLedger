#!/usr/bin/python3
"""Read-only restore reconciliation. TOS authenticates the session upstream."""
import argparse
import csv
import hashlib
import hmac
import html
import io
import json
import os
import re
import socket
import socketserver
import stat
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path

FIELDS = ["object_key", "size_bytes", "sha256_optional", "etag_optional"]
LABELS = {
    "VERIFIED_HASH": "哈希一致 / Hash verified",
    "SIZE_ONLY_UNVERIFIED": "仅大小一致，未验证 / Size only, unverified",
    "HASH_MISMATCH": "哈希不符 / Hash mismatch",
    "SIZE_MISMATCH": "大小不符 / Size mismatch",
    "MISSING_IN_RESTORE": "恢复缺失 / Missing",
    "EXTRA_IN_RESTORE": "恢复多出 / Extra",
}
LIMIT = 10000
MAX_BODY = 8 * 1024 * 1024


def check(condition, message="Invalid input / 输入无效"):
    if not condition:
        raise ValueError(message)


def valid_key(key):
    check(isinstance(key, str) and 0 < len(key.encode()) <= 4096
          and not re.search(r"[\x00-\x1f\\]|^[a-zA-Z]:", key)
          and all(part not in ("", ".", "..") for part in key.split("/")),
          "Unsafe or unsupported key / 路径不安全或不支持")


def parse_manifest(text):
    check(isinstance(text, str) and len(text.encode()) <= MAX_BODY)
    reader = csv.reader(io.StringIO(text.removeprefix("\ufeff"), newline=""), strict=True)
    check(next(reader, None) == FIELDS, "Invalid CSV header / 表头错误")
    entries = {}
    for row in reader:
        if not row:
            continue
        check(len(row) == 4 and len(entries) < LIMIT, "Invalid row or limit / 行格式或数量超限")
        key, size, digest, etag = row
        valid_key(key)
        check(key not in entries, "Duplicate key / 重复路径")
        check(re.fullmatch("[0-9]{1,19}", size) and int(size) < 2**63,
              "Invalid size / 大小无效")
        check(not digest or re.fullmatch("[0-9a-fA-F]{64}", digest),
              "Invalid SHA-256 / 哈希格式错误")
        check(len(etag.encode()) <= 512 and "\0" not in etag)
        entries[key] = (int(size), digest.lower(), etag)
    return entries


def load_roots(path):
    roots = json.loads(Path(path).read_text(encoding="utf-8"))
    check(type(roots) is list)
    result = {}
    for item in roots:
        check(type(item) is dict and set(item) == {"id", "path"})
        name, folder = item["id"], item["path"]
        check(isinstance(name, str) and re.fullmatch(r"[\w -]{1,64}", name)
              and name.strip() and name not in result)
        check(isinstance(folder, str) and folder.startswith("/"))
        valid_key(folder[1:])
        result[name] = folder
    return result


@contextmanager
def directory(parent, name):
    # Every component, including the configured root, is opened without following links.
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def scan(folder, entries):
    check(folder.startswith("/"))
    valid_key(folder[1:])
    found = {}
    skipped = 0
    visited = 0

    def descend(parent, parts):
        if parts:
            with directory(parent, parts[0]) as child:
                descend(child, parts[1:])
            return
        walk(parent, "", 0)

    def walk(parent, prefix, depth):
        nonlocal skipped, visited
        check(depth <= 96, "Directory too deep / 目录过深")
        before = identity(os.fstat(parent))
        with os.scandir(parent) as children:
            for child in children:
                visited += 1
                check(visited <= 50000, "Tree too large / 目录条目过多")
                info = child.stat(follow_symlinks=False)
                key = prefix + child.name
                if stat.S_ISDIR(info.st_mode):
                    with directory(parent, child.name) as sub:
                        check(identity(os.fstat(sub)) == identity(info), "Directory changed / 目录已变化")
                        walk(sub, key + "/", depth + 1)
                elif stat.S_ISREG(info.st_mode):
                    valid_key(key)
                    check(len(found) < LIMIT, "File limit exceeded / 文件过多")
                    size, expected, _ = entries.get(key, (None, "", ""))
                    digest = ""
                    if expected and size == info.st_size:
                        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                        with os.fdopen(os.open(child.name, flags, dir_fd=parent), "rb") as stream:
                            check(identity(os.fstat(stream.fileno())) == identity(info),
                                  "File changed / 文件已变化")
                            sha = hashlib.sha256()
                            while block := stream.read(1024 * 1024):
                                sha.update(block)
                            check(identity(os.fstat(stream.fileno())) == identity(info),
                                  "File changed / 文件已变化")
                            digest = sha.hexdigest()
                    found[key] = (info.st_size, digest)
                else:
                    skipped += 1
        check(identity(os.fstat(parent)) == before, "Directory changed / 目录已变化")

    with directory(None, "/") as root:
        descend(root, folder[1:].split("/"))
    return found, skipped


def reconcile(name, entries, found, skipped=0):
    counts = dict.fromkeys(LABELS, 0)
    rows = []
    for key in sorted(entries.keys() | found.keys()):
        size, expected, etag = entries.get(key, (None, "", ""))
        actual, digest = found.get(key, (None, ""))
        if size is None:
            status = "EXTRA_IN_RESTORE"
        elif actual is None:
            status = "MISSING_IN_RESTORE"
        elif size != actual:
            status = "SIZE_MISMATCH"
        elif not expected:
            status = "SIZE_ONLY_UNVERIFIED"
        elif expected != digest:
            status = "HASH_MISMATCH"
        else:
            status = "VERIFIED_HASH"
        counts[status] += 1
        rows.append(dict(object_key=key, status=status, label=LABELS[status],
                         expected_bytes=size, actual_bytes=actual, expected_sha256=expected,
                         actual_sha256=digest, etag=etag))
    return dict(root=name, counts=counts, skipped=skipped, rows=rows, labels=LABELS)


def audit(roots, name, manifest):
    check(isinstance(name, str) and name in roots, "Unknown folder / 目录未授权")
    entries = parse_manifest(manifest)
    found, skipped = scan(roots[name], entries)
    return reconcile(name, entries, found, skipped)


def sample():
    good = hashlib.sha256(b"good").hexdigest()
    manifest = ",".join(FIELDS) + "\n" + (
        f"照片/春 日.jpg,4,{good},\narchive.zip,6,,0123456789abcdef0123456789abcdef-3\n"
        f"silent.bin,4,{good},\nnotes.txt,21,,\nmissing.txt,7,,\n")
    files = {"照片/春 日.jpg": b"good", "archive.zip": b"123456", "silent.bin": b"oops",
             "notes.txt": b"short", "extra.txt": b"+"}
    entries = parse_manifest(manifest)
    found = {k: (len(v), hashlib.sha256(v).hexdigest() if entries.get(k, (0, ""))[1] else "")
             for k, v in files.items()}
    return manifest, reconcile("示例 / Sample", entries, found)


COLUMNS = ["object_key", "status", "label", "expected_bytes", "actual_bytes",
           "expected_sha256", "actual_sha256", "etag"]
HEADINGS = ["路径 / Key", "状态 / Status", "说明 / Result", "清单字节 / Expected bytes",
            "实际字节 / Actual bytes", "清单 / Expected SHA-256", "实际 / Actual SHA-256", "ETag"]


def spreadsheet(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def export(report, fmt):
    if fmt == "json":
        return json.dumps(report, ensure_ascii=False).encode()
    if fmt == "csv":
        buf = io.StringIO(newline="")
        writer = csv.writer(buf)
        writer.writerow(["root", "skipped"] + COLUMNS)
        for row in report["rows"]:
            writer.writerow([spreadsheet(report["root"]), report["skipped"]] +
                            [spreadsheet(row[k]) for k in COLUMNS])
        return buf.getvalue().encode("utf-8-sig")
    check(fmt == "html")
    title = "RestoreLedger · 恢复对账报告 / Restore audit"
    parts = [f'<!doctype html><meta charset="utf-8"><title>{title}</title>',
             '<style>body{font:15px system-ui;margin:3%}table{border-collapse:collapse;width:100%}'
             'th,td{border:1px solid #aaa;padding:7px;overflow-wrap:anywhere;white-space:pre-wrap}'
             'th{background:#daeae8}</style>',
             f'<h1>{title}</h1><h2>{html.escape(report["root"])}</h2>',
             f'<p>跳过链接及特殊项 / Links and special entries skipped · {report["skipped"]}</p>',
             '<p>ETag 仅供参考 / ETag is informational only.</p>']
    parts.extend(f"<p>{LABELS[k]} · {n}</p>" for k, n in report["counts"].items())
    parts.append("<table><tr>" + "".join(f"<th>{h}</th>" for h in HEADINGS) + "</tr>")
    for row in report["rows"]:
        parts.append("<tr>" + "".join(
            f'<td>{html.escape(str(row[k])) if row[k] is not None else "—"}</td>'
            for k in COLUMNS) + "</tr>")
    return ("".join(parts) + "</table>").encode()


def bundle(report):
    return {"report": report, "html": export(report, "html").decode(),
            "csv": export(report, "csv").decode()}


def authorized(headers):
    tokens = headers.get_all("X-Csrf-Token", [])
    site = headers.get_all("Sec-Fetch-Site", [])
    if len(tokens) != 1 or site not in ([], ["none"], ["same-origin"]):
        return False
    cookies = {}
    for line in headers.get_all("Cookie", []):
        for pair in line.split(";"):
            key, _, value = pair.strip().partition("=")
            if key in ("TMSESSNAME", "X-Csrf-Token"):
                if key in cookies or not value.strip():
                    return False
                cookies[key] = value
    return (bool(cookies.get("TMSESSNAME")) and "X-Csrf-Token" in cookies and
            hmac.compare_digest(cookies["X-Csrf-Token"].encode(), tokens[0].encode()))


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, *args):
        pass

    def respond(self, code, result):
        body = json.dumps(result, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not authorized(self.headers):
            return self.respond(403, {"error": "TOS session / CSRF"})
        app = self.server.app
        path = self.path
        for prefix in ("/v2/proxy/" + app, "/" + app):
            if path.startswith(prefix + "/"):
                path = path[len(prefix):]
                break
        if path == "/api/roots" and self.command == "GET":
            return self.respond(200, {"roots": list(self.server.roots)})
        if path != "/api/audit" or self.command != "POST":
            return self.respond(404, {})
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or not re.fullmatch("[0-9]{1,9}", lengths[0])
                or int(lengths[0]) > MAX_BODY or "Transfer-Encoding" in self.headers
                or self.headers.get_content_type() != "application/json"):
            return self.respond(400, {"error": "JSON ≤ 8 MiB"})
        try:
            raw = self.rfile.read(int(lengths[0]))
            check(len(raw) == int(lengths[0]))
            data = json.loads(raw.decode())
            check(type(data) is dict and set(data) == {"root", "manifest"})
            result = audit(self.server.roots, data["root"], data["manifest"])
        except (csv.Error, ValueError, RecursionError):
            return self.respond(400, {"error": "Check manifest and folder / 请检查清单与目录"})
        except OSError:
            return self.respond(409, {"error": "Cannot read folder safely / 无法安全读取目录"})
        self.respond(200, bundle(result))

    do_POST = do_GET


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    parser.add_argument("--roots-file", required=True)
    args = parser.parse_args()
    check(args.socket in ("/var/api/restoreledger.sock", "/var/api/restoreledger-arm64.sock"))
    check(os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1")
    with socket.socket(fileno=3) as listener:
        check(listener.family == socket.AF_UNIX and listener.getsockname() == args.socket
              and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
        # Serialize audits to bound disk load and memory usage on small NAS hosts.
        with socketserver.UnixStreamServer(args.socket, Handler, bind_and_activate=False) as server:
            server.socket.close()
            server.socket = listener
            server.app = Path(args.socket).stem
            server.roots = load_roots(args.roots_file)
            server.serve_forever()


if __name__ == "__main__":
    main()
