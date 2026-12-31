"""在 Windows 上构建可离线安装的 x86_64 APK。仅使用 Python 标准库。"""
import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tomllib
import urllib.request

BASE = Path(__file__).resolve().parent
TARGET = "x86_64-unknown-linux-musl"
NAME = "luci-app-resgw"
VERSION = tomllib.loads((BASE / "Cargo.toml").read_text())["package"]["version"] + "-r1"
CORE = "v1.19.35"
REPO = "https://github.com/MetaCubeX/mihomo"
POST = b"""#!/bin/sh
set -e
chmod 600 /etc/config/resgw
/usr/lib/resgw/resgw-config migrate
/etc/init.d/resgw-history enable
/etc/init.d/resgw-history start
/etc/init.d/resgw enable
/etc/init.d/resgw start
rm -f /tmp/luci-indexcache*
/etc/init.d/rpcd reload
"""
PRE_REMOVE = b"""#!/bin/sh
if [ "$(uci -q get resgw.main.enabled)" = 1 ] && [ -n "$(uci -q get resgw.main.devices)" ]; then
    echo 'Disable residential routing or revoke all devices before removal.' >&2
    exit 1
fi
/etc/init.d/resgw stop
/etc/init.d/resgw disable
/etc/init.d/resgw-history stop
/etc/init.d/resgw-history disable
rm -f /etc/resgw/history.sqlite3 /etc/resgw/history.sqlite3-wal /etc/resgw/history.sqlite3-shm
rm -f /tmp/luci-indexcache*
"""
TIME = int(os.environ.get("SOURCE_DATE_EPOCH", (BASE / "Cargo.toml").stat().st_mtime))
KMOD_ABI = "6.12.103-1-0413601b1c3f0490e17f340fe09229ea"
KMOD_REPO = f"https://downloads.immortalwrt.org/releases/25.12.2/targets/x86/64/kmods/{KMOD_ABI}"
KMOD_FILES = {
    "packages.adb": "fdf15e76179c2077cd77ef9a2e84210f37c9773144e4f2b7c07db25e9810c127",
    "kmod-nf-tproxy-6.12.103-r1.apk": "724c9cb211ea76dba56b6e517faa4f41d6d2cc0a86084f4047000423934a0a39",
    "kmod-nft-tproxy-6.12.103-r1.apk": "8bf2bcd3fd9e08ef62d9e68a3081c83ca0c699bd33e8e6e8abaa8e2a96e3417e",
}


def get(cache, filename, url, expected):
    path = cache / filename
    if path.is_file():
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"SHA256 mismatch for {filename}")
    if not path.is_file():
        path.write_bytes(data)
    return data


def archive(entries, control=False):
    stream = io.BytesIO()
    with tarfile.open(mode="w", fileobj=stream, format=tarfile.PAX_FORMAT) as tar:
        for name, (data, mode) in sorted(entries.items()):
            entry = tarfile.TarInfo(name)
            entry.uname = entry.gname = "root"
            entry.mtime = TIME
            entry.mode = mode
            if data is None:
                entry.type = tarfile.DIRTYPE
                tar.addfile(entry)
            else:
                entry.size = len(data)
                if not control:
                    entry.pax_headers["APK-TOOLS.checksum.SHA1"] = hashlib.sha1(data).hexdigest()
                tar.addfile(entry, io.BytesIO(data))
        end = stream.tell()
    # APK v2 先写不带 tar 结束块的控制段，数据段独立 gzip。
    return gzip.compress(stream.getvalue()[:end if control else None], compresslevel=6, mtime=0)


def build(cache):
    build_env = dict(os.environ, CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="rust-lld")
    if "CC_x86_64_unknown_linux_musl" not in build_env:
        # Windows 上用 Zig 为静态 SQLite 编译 C 源码，目标使用 Zig 识别的三元组。
        build_env.update(CC_x86_64_unknown_linux_musl="zig cc -target x86_64-linux-musl",
                         AR_x86_64_unknown_linux_musl="zig ar", CRATE_CC_NO_DEFAULTS="1",
                         CFLAGS_x86_64_unknown_linux_musl="-Os -ffunction-sections -fdata-sections -fPIC")
    subprocess.run(
        ["cargo", "build", "--manifest-path", str(BASE / "Cargo.toml"),
         "--release", "--locked", "--target", TARGET, "--target-dir", str(BASE / "target")],
        check=True, env=build_env,
    )
    core = gzip.decompress(get(
        cache, "linux.gz", f"{REPO}/releases/download/{CORE}/mihomo-linux-amd64-{CORE}.gz",
        "1230ba33f77f9da3a79583a4ebaacf12c4fb61884a4e9f178e96ced3f685f72a"))
    license_data = get(
        cache, "mihomo.LICENSE", f"https://raw.githubusercontent.com/MetaCubeX/mihomo/{CORE}/LICENSE",
        "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986")
    files = {
        "usr/lib/resgw/mihomo": (core, 0o755),
        "usr/lib/resgw/resgw-config": ((BASE / "target" / TARGET / "release/resgw-config").read_bytes(), 0o755),
        "usr/share/resgw/LICENSE": ((BASE / "LICENSE").read_bytes(), 0o644),
        "usr/share/resgw/mihomo.LICENSE": (license_data, 0o644),
        "usr/share/resgw/mihomo.source": (f"{REPO}/tree/{CORE}\n{REPO}/releases/tag/{CORE}\n".encode(), 0o644),
    }
    for path in (BASE / "root").rglob("*"):
        if path.is_file():
            name = path.relative_to(BASE / "root").as_posix()
            data = path.read_bytes().replace(b"\r\n", b"\n")
            mode = 0o755 if data.startswith(b"#!") else 0o644
            files[name] = (data, 0o600 if name == "etc/config/resgw" else mode)
    size = sum((len(data) + 4095) // 4096 * 4096 for data, _ in files.values())
    for name in list(files):
        for parent in Path(name).parents:
            if parent != Path("."):
                files[parent.as_posix()] = (None, 0o755)
    payload = archive(files)
    meta = f"""pkgname = {NAME}
pkgver = {VERSION}
pkgdesc = Residential proxy gateway for LuCI (Mihomo {CORE})
url = https://github.com/JungleZy/dick-wsl-proxy
builddate = {TIME}
size = {size}
arch = x86_64
license = MIT AND GPL-3.0-only
depend = luci-base
depend = firewall4
depend = ca-bundle
depend = curl
datahash = {hashlib.sha256(payload).hexdigest()}
"""
    return archive({
        ".PKGINFO": (meta.encode(), 0o644),
        ".post-install": (POST, 0o755),
        ".post-upgrade": (POST, 0o755),
        ".pre-deinstall": (PRE_REMOVE, 0o755),
    }, control=True) + payload


def offline_bundle(cache, package):
    files = {
        package.name: package.read_bytes(),
        "install.sh": (BASE / "install.sh").read_bytes().replace(b"\r\n", b"\n"),
        "README.md": (BASE / "README.md").read_bytes(),
    }
    for name, expected in KMOD_FILES.items():
        files[name] = get(cache, name, f"{KMOD_REPO}/{name}", expected)
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items()
    ).encode()
    path = package.parent / "resgw-immortalwrt-25.12.2-x86_64.tar.gz"
    with path.open("wb") as output, gzip.GzipFile(fileobj=output, mode="wb", mtime=0, compresslevel=1) as zipped:
        with tarfile.open(mode="w", fileobj=zipped, format=tarfile.USTAR_FORMAT) as tar:
            for name, data in files.items():
                entry = tarfile.TarInfo("resgw-offline/" + name)
                entry.size = len(data)
                entry.mtime = TIME
                entry.mode = 0o755 if name == "install.sh" else 0o644
                tar.addfile(entry, io.BytesIO(data))
    return path


def checksum(path):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_suffix(path.suffix + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="ascii")
    print(path, path.stat().st_size, digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=BASE / "target/downloads")
    parser.add_argument("--out", type=Path, default=BASE / "target/dist")
    parser.add_argument("--bundle", action="store_true", help="包含与 ImmortalWrt 25.12.2 匹配的 UDP 模块")
    options = parser.parse_args()
    options.cache.mkdir(parents=True, exist_ok=True)
    options.out.mkdir(parents=True, exist_ok=True)
    package = options.out / f"{NAME}-{VERSION}-x86_64.apk"
    package.write_bytes(build(options.cache))
    checksum(package)
    if options.bundle:
        checksum(offline_bundle(options.cache, package))
