import hashlib
import io
import json
import lzma
import sys
import tarfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
from app import restoreledger_server as backend

VERSION = "1.0.0"
LANGUAGES = (
    "zh-cn zh-hk en-us ko-kr ja-jp de-de fr-fr it-it es-es hu-hu pl-pl tr-tr ru-ru pt-pt "
    "cs-cz da-dk nl-nl nb-no sv-se el-gr ro-ro th-th vi-vn id-id ar-sa he-il"
).split()


def tar_bytes(files, *, web=False):
    """Use explicit ownership and modes even on Windows and DrvFS mounts."""
    buf = io.BytesIO()
    parents = {p.as_posix() for name in files for p in PurePosixPath(name).parents if str(p) != "."}
    names = sorted(parents | set(files))
    with tarfile.open(
        fileobj=buf, mode="w:bz2" if web else "w", format=tarfile.GNU_FORMAT
    ) as archive:
        for name in names:
            item = tarfile.TarInfo("./" + name)
            item.uid = item.gid = 0
            item.mtime = 0  # Deterministic archive metadata, independent of the build host.
            item.uname = item.gname = "root"
            if name in parents:
                item.type, item.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(item)
            else:
                item.mode, content = files[name]
                item.size = len(content)
                archive.addfile(item, io.BytesIO(content))
    return buf.getvalue()


def deb_bytes(control, files):
    # Debian 2.0 format. No dependency on the host's chmod semantics or a root build.
    out = io.BytesIO()
    out.write(b"!<arch>\n")
    for name, body in (
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", control),
        ("data.tar.xz", files),
    ):
        if isinstance(body, dict):
            body = lzma.compress(tar_bytes(body), format=lzma.FORMAT_XZ, preset=3)
        header = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(body):<10}" + chr(96) + "\n"
        out.write(header.encode("ascii"))
        out.write(body)
        if len(body) % 2:
            out.write(b"\n")
    return out.getvalue()




TARGETS = {"amd64": ("x86_64", "restoreledger"), "arm64": ("aarch64", "restoreledger-arm64")}
HELP = "https://michaelwuwar.github.io/portfolio/restoreledger/help/"


def read(name):
    return (ROOT / name).read_text(encoding="utf-8").encode()


def generate():
    manifest, report = backend.sample()
    demo = json.dumps(dict(manifest=manifest, bundle=backend.bundle(report)), ensure_ascii=False)
    (ROOT / "ui/sample.js").write_text("const SAMPLE = " + demo + ";\n", encoding="utf-8", newline="\n")
    policy = read("ui/index.html").decode().split("<article>")[1].split("</article>")[0]
    labels = "".join(f"<li>{k} · {v}</li>" for k, v in backend.LABELS.items())
    help_page = read("packaging/help.html").decode().replace("@LABELS@", labels)
    for slug, content in [("privacy", policy), ("help", help_page)]:
        folder = ROOT / "site/restoreledger" / slug
        folder.mkdir(parents=True, exist_ok=True)
        page = f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>RestoreLedger · {slug.title()}</title>
<style>body{{background:#0b141f;color:#d9e6ef;font:16px/1.7 system-ui;margin:5% auto;
max-width:820px;padding:0 20px}}a,h2{{color:#64e2c1}}pre{{padding:16px;background:#172731;
white-space:pre-wrap;overflow-wrap:anywhere}}h1{{line-height:1.3}}</style>
<body><main>{content}</main></body></html>
"""
        (folder / "index.html").write_text(page, encoding="utf-8", newline="\n")


def languages():
    sections = []
    for tag in LANGUAGES:
        if tag == "zh-cn":
            title = "恢复对账 RestoreLedger"
            desc = "将 S3 或 MinIO 备份清单与本地恢复目录逐文件对账。"
            note = "六类结果，支持 HTML、CSV 和 JSON 导出。"
            important = "请先授权只读目录。ETag 不能用于 SHA-256 验证。"
        else:
            title = "RestoreLedger"
            desc = "Audit restored NAS files against S3 or MinIO manifests."
            note = "Six outcomes with HTML, CSV and JSON reports."
            important = "Approve read-only folders first. ETags do not verify SHA-256."
        sections.append(f'[{tag}]\nname = "{title}"\nauth = "michaelwu"\n'
                        f'descript = "{desc}"\nrelease_note = "{note}"\nimportant = "{important}"\n')
    return "\n".join(sections).encode()


def package(arch):
    platform, app = TARGETS[arch]
    base = "usr/local/" + app + "/"
    config = dict(id=app, package=app, system_id=app, user=app, application_type="deb",
                  platform=platform, version=VERSION, publisher="michaelwu",
                  icon=f"/images/icons/{app}.svg", help=HELP, beta=False, low_version="7.0",
                  category=["Utilities"], exec=True, type="iframe", path=f"/{app}/",
                  width=1180, height=760, resize=True, maxmin=True, allow_open_in_mobile=False,
                  relation=[])

    def render(name):
        body = read("packaging/templates/" + name).replace(b"@ID@", app.encode())
        if name == "postinst":
            for kind in ("service", "socket"):
                digest = hashlib.sha256(render("app." + kind)).hexdigest()
                body = body.replace(f"@{kind.upper()}_HASH@".encode(), digest.encode())
        return body

    assets = {name: (0o644, read("ui/" + name)) for name in
              ("index.html", "app.js", "sample.js", "style.css", "restoreledger.svg")}
    payload = {
        **assets,
        "webui.bz2": (0o644, tar_bytes(assets, web=True)),
        "config.ini": (0o644, (json.dumps(config, indent=2) + "\n").encode()),
        f"{app}.lang": (0o644, languages()),
        f"images/icons/{app}.svg": assets["restoreledger.svg"],
        "bin/restoreledger_server.py": (0o755, read("app/restoreledger_server.py")),
        "depends/etc/roots.json": (0o600, b"[]\n"),
        f"init.d/{app}.service": (0o644, render("app.service")),
        f"init.d/{app}.socket": (0o644, render("app.socket")),
        "CHANGELOG.md": (0o644, read("CHANGELOG.md")),
        "licenses/LICENSE": (0o644, read("LICENSE")),
        "licenses/FrameLedger-LICENSE.txt": (0o644, read("packaging/FrameLedger-LICENSE.txt")),
        "licenses/NOTICE": (0o644, read("packaging/NOTICE")),
    }
    files = {base + key: value for key, value in payload.items()}
    fields = f"""Package: {app}
Version: {VERSION}
Architecture: {arch}
Section: utils
Priority: optional
Maintainer: michaelwu <warlinestudio@gmail.com>
Depends: systemd, python3 (>= 3.10)
Description: read-only S3 and MinIO restore reconciliation for TOS 7
 Compare manifest sizes and SHA-256 values with local files and export reports.
"""
    controls = {name: (0o755, render(name)) for name in ("preinst", "postinst", "prerm", "postrm")}
    controls["control"] = (0o644, fields.encode())
    controls["conffiles"] = (0o644, f"/{base}depends/etc/roots.json\n".encode())
    sums = [hashlib.md5(data, usedforsecurity=False).hexdigest() + "  " + name + "\n"
            for name, (_, data) in sorted(files.items())]
    controls["md5sums"] = (0o644, "".join(sums).encode())
    return deb_bytes(controls, files)


def build():
    generate()
    output = ROOT / "dist"
    output.mkdir(exist_ok=True)
    for arch, (platform, app) in TARGETS.items():
        path = output / f"{app}_{VERSION}_{platform}.deb"
        body = package(arch)
        path.write_bytes(body)
        digest = hashlib.sha256(body).hexdigest()
        path.with_suffix(".deb.sha256").write_bytes(f"{digest}  {path.name}\n".encode())
        print(digest, path.name)


if __name__ == "__main__":
    build()
