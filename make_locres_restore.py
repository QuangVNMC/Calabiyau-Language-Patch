#!/usr/bin/env python3
"""make_locres_restore.py - build an `adb restore` archive that drops a Game.locres
into one or more packages' internal files dir, with NO root.

    ./make_locres_restore.py --locres Game.locres \
        --pkg com.idreamsky.klbqm \
        --pkg com.idreamsky.klbqm.bilibili \
        -o locres-restore.ab
    adb restore locres-restore.ab        # then confirm on the device

Why it works: an `adb backup` archive is a zlib-compressed tar. `adb restore`
feeds it to the target app's default BackupAgent, which runs as the app's own
uid, so files land in /data/user/0/<pkg>/files/... with the right owner AND the
right SELinux label, with no su/root involved.

Archive layout (per package, sections must stay contiguous):

    apps/<pkg>/_manifest                 # 8 text lines, see MANIFEST FORMAT
    apps/<pkg>/f/<path under data dir>   # the payload files

MANIFEST FORMAT (written by BackupManagerService, verified byte-exact):

    1                       manifest version
    <package name>
    <versionCode>
    <platform sdk int>
    <installer package name>            (usually empty)
    0
    1
    <signing certificate, DER, hex>     (trailing newline)

The device checks that cert against the installed APK's signer and checks the
versionCode, so a manifest is per-package and can be:

    1. --manifest PKG=FILE        explicit manifest blob
    2. <manifest-dir>/PKG.bin     cache (auto-written, reused offline)
    3. --from-ab  PKG=backup.ab   lifted out of a real `adb backup`
    4. --apk      [PKG=]app.apk   synthesised from that APK's signing cert
                                  (package + versionCode read from the APK)
    5. --pull-apk PKG             pull the installed APK over adb, then (4)
    6. --harvest                  run `adb backup` for the package, then (3)

Caveats:
  * Only internal domains (f/ r/ db/ sp/) are reachable - this cannot write
    /sdcard/Android/data/...
  * Every package in the archive is force-stopped after restore
    (KILL_AFTER_RESTORE); killing a game mid resource-download makes it restart
    the download from 0% on the next launch.
  * No APKs are installed by this archive (manifest version 5, payload only).
"""
import argparse
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DEST = "UE4Game/PM/PM/Content/Localization/Game/zh-Hans/Game.locres"
DEFAULT_PKGS = ["com.idreamsky.klbqm"]
DEFAULT_PLATFORM = 37
HEADER = b"ANDROID BACKUP\n5\n1\nnone\n"


# ----------------------------------------------------------------- tar writer --
def _add_bytes(tar, name, data, mode=0o600):
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = 0
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    ti.type = tarfile.REGTYPE
    tar.addfile(ti, io.BytesIO(data))


def _add_dir(tar, name):
    ti = tarfile.TarInfo(name)
    ti.size = 0
    ti.mode = 0o775
    ti.mtime = 0
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    ti.type = tarfile.DIRTYPE
    tar.addfile(ti)


def write_section(tar, pkg, manifest, payloads):
    """One package section: _manifest first, then the files under f/."""
    _add_bytes(tar, f"apps/{pkg}/_manifest", manifest)
    for src, dest in payloads:
        dest = dest.lstrip("/")
        parts = dest.split("/")[:-1]
        for i in range(len(parts)):
            _add_dir(tar, f"apps/{pkg}/f/" + "/".join(parts[: i + 1]))
        _add_bytes(tar, f"apps/{pkg}/f/{dest}", open(src, "rb").read(), 0o644)


# ------------------------------------------------------------ manifest helpers --
def synth_manifest(pkg, version_code, platform, cert_der):
    """Build the text manifest. Byte-identical to what a device writes."""
    return (f"1\n{pkg}\n{version_code}\n{platform}\n\n0\n1\n"
            f"{cert_der.hex()}\n").encode()


def _openssl(*args, stdin=None):
    return subprocess.run(("openssl",) + args, input=stdin,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=True).stdout


def cert_der_from_pkcs7(data):
    """DER of the signing cert inside a v1 META-INF/*.RSA|DSA|EC blob."""
    pem = _openssl("pkcs7", "-inform", "DER", "-print_certs", stdin=data)
    first = pem.split(b"-----END CERTIFICATE-----")[0] + b"-----END CERTIFICATE-----\n"
    return _openssl("x509", "-inform", "PEM", "-outform", "DER", stdin=first)


def cert_der_from_apk(apk_path):
    """Signing cert DER of a local APK (v1 signature block, no full read)."""
    with zipfile.ZipFile(apk_path) as z:
        for name in z.namelist():
            if name.upper().startswith("META-INF/") and name.upper().endswith(
                    (".RSA", ".DSA", ".EC")):
                return cert_der_from_pkcs7(z.read(name))
    raise RuntimeError(f"no v1 signature block (META-INF/*.RSA) in {apk_path}; "
                       "use --from-ab or --harvest instead")


# ------------------------------------------------------- binary manifest parse --
# Just enough of the AXML container to pull package="..." and versionCode="..."
# out of an APK's AndroidManifest.xml without any external tool.
_AXML_START_ELEMENT = 0x0102
_AXML_STRING_POOL = 0x0001


def _axml_strings(data, off):
    """Decode an AXML string-pool chunk at `off` -> list[str]."""
    hsize = int.from_bytes(data[off + 2:off + 4], "little")
    count = int.from_bytes(data[off + 8:off + 12], "little")
    flags = int.from_bytes(data[off + 16:off + 20], "little")
    str_start = int.from_bytes(data[off + 20:off + 24], "little")
    utf8 = bool(flags & 0x100)
    offsets = [int.from_bytes(data[off + hsize + 4 * i: off + hsize + 4 * i + 4], "little")
               for i in range(count)]
    base = off + str_start
    out = []
    for o in offsets:
        p = base + o
        if utf8:
            n1 = data[p]
            p += 2 if n1 & 0x80 else 1          # utf16 length (skip)
            n = data[p]
            if n & 0x80:
                n = ((n & 0x7f) << 8) | data[p + 1]
                p += 2
            else:
                p += 1
            out.append(data[p:p + n].decode("utf-8", "replace"))
        else:
            n = int.from_bytes(data[p:p + 2], "little")
            p += 2
            if n & 0x8000:
                n = ((n & 0x7fff) << 16) | int.from_bytes(data[p:p + 2], "little")
                p += 2
            out.append(data[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def apk_info(apk_path):
    """(package name, versionCode) straight from the APK's binary manifest."""
    with zipfile.ZipFile(apk_path) as z:
        data = z.read("AndroidManifest.xml")
    if int.from_bytes(data[0:2], "little") != 0x0003:
        raise RuntimeError(f"{apk_path}: not a binary AndroidManifest.xml")
    strings = []
    off = 8
    total = int.from_bytes(data[4:8], "little")
    while off < total:
        ctype = int.from_bytes(data[off:off + 2], "little")
        csize = int.from_bytes(data[off + 4:off + 8], "little")
        if ctype == _AXML_STRING_POOL:
            strings = _axml_strings(data, off)
        elif ctype == _AXML_START_ELEMENT:
            name = strings[int.from_bytes(data[off + 20:off + 24], "little")]
            if name == "manifest":
                acount = int.from_bytes(data[off + 28:off + 30], "little")
                # attributes begin after the 16-byte node header, at +attributeStart
                astart = off + 16 + int.from_bytes(data[off + 24:off + 26], "little")
                pkg, vcode = None, None
                for i in range(acount):
                    a = astart + 20 * i
                    aname = strings[int.from_bytes(data[a + 4:a + 8], "little")]
                    raw = int.from_bytes(data[a + 8:a + 12], "little")
                    dtype = data[a + 15]
                    aval = int.from_bytes(data[a + 16:a + 20], "little")
                    if aname == "package":
                        pkg = strings[raw] if raw != 0xFFFFFFFF else strings[aval]
                    elif aname == "versionCode":
                        vcode = aval
                if pkg and vcode is not None:
                    return pkg, vcode
        off += csize or 8
    raise RuntimeError(f"{apk_path}: cannot find package/versionCode in manifest")


def manifest_from_ab(ab_path):
    """The first `_manifest` inside an ANDROID BACKUP archive."""
    with open(ab_path, "rb") as f:
        hdr = b""
        while hdr.count(b"\n") < 4:
            c = f.read(1)
            if not c:
                raise RuntimeError("bad archive header")
            hdr += c
        d = zlib.decompressobj()
        buf = bytearray()
        while len(buf) < 4096:
            c = f.read(1 << 16)
            if not c:
                break
            buf += d.decompress(c)
        size = int(bytes(buf[124:136]).split(b"\0")[0].strip() or b"0", 8)
        while len(buf) < 512 + size:
            c = f.read(1 << 16)
            if not c:
                raise RuntimeError("truncated archive")
            buf += d.decompress(c)
        return bytes(buf[512:512 + size])


def cache_path(manifest_dir, pkg):
    return os.path.join(manifest_dir, f"{pkg}.bin")


def read_cache(manifest_dir, pkg):
    p = cache_path(manifest_dir, pkg)
    return open(p, "rb").read() if os.path.exists(p) else None


def write_cache(manifest_dir, pkg, data):
    os.makedirs(manifest_dir, exist_ok=True)
    with open(cache_path(manifest_dir, pkg), "wb") as f:
        f.write(data)
    return cache_path(manifest_dir, pkg)


# -------------------------------------------------------------------- adb glue --
def adb(*args, check=True, capture=True):
    return subprocess.run(("adb",) + args, check=check,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None)


def device_present():
    try:
        return adb("get-state", check=False).returncode == 0
    except Exception:
        return False


def version_code(pkg):
    out = adb("shell", "dumpsys", "package", pkg).stdout.decode("utf-8", "replace")
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("versionCode="):
            return int(line.split("=", 1)[1].split()[0])
    raise RuntimeError(f"cannot read versionCode of {pkg} (app installed?)")


def tap_allow():
    """Tap the allow button of the backup/restore confirmation dialog."""
    xml = adb("shell", "uiautomator dump /sdcard/_bm.xml >/dev/null 2>&1; "
                       "cat /sdcard/_bm.xml", check=False).stdout.decode("utf-8", "replace")
    m = re.search(r'resource-id="com\.android\.backupconfirm:id/button_allow"[^>]*'
                  r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', xml)
    if not m:
        return False
    cx = (int(m.group(1)) + int(m.group(3))) // 2
    cy = (int(m.group(2)) + int(m.group(4))) // 2
    adb("shell", "input", "tap", str(cx), str(cy), check=False)
    return True


def harvest_manifest(pkg, keep_ab=False, timeout=1800):
    """Run `adb backup` for one package and pull its _manifest out."""
    tmp = tempfile.mktemp(suffix=".ab")
    print(f"    harvesting {pkg} via adb backup (this can take a while)...")
    proc = subprocess.Popen(("adb", "backup", "-f", tmp, "-noapk", "-nosystem", pkg),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    t0 = time.time()
    while proc.poll() is None:
        if time.time() - t0 > timeout:
            proc.kill()
            raise RuntimeError(f"adb backup timed out for {pkg}")
        tap_allow()
        time.sleep(1.5)
    out = (proc.stdout.read() if proc.stdout else b"").decode("utf-8", "replace")
    if proc.returncode != 0 or not os.path.exists(tmp) or os.path.getsize(tmp) < 1024:
        raise RuntimeError(f"adb backup failed for {pkg}: {out.strip()}")
    data = manifest_from_ab(tmp)
    if not keep_ab:
        os.unlink(tmp)
    return data


def pull_apk(pkg):
    path = adb("shell", "pm", "path", pkg).stdout.decode().strip()
    if not path.startswith("package:"):
        raise RuntimeError(f"{pkg} not installed")
    remote = path.split(":", 1)[1]
    size = int(adb("shell", "stat", "-c", "%s", remote).stdout.decode().strip() or 0)
    print(f"    pulling {remote} ({size / 1e9:.2f} GB) - full APK pull")
    local = os.path.join(tempfile.gettempdir(), f"{pkg}.base.apk")
    adb("pull", remote, local, capture=False)
    return local


def resolve_manifest(pkg, a, spec):
    if pkg in spec["manifest"]:
        return open(spec["manifest"][pkg], "rb").read(), "explicit --manifest"

    cached = read_cache(a.manifest_dir, pkg)
    if cached and not a.no_cache:
        return cached, f"cache {cache_path(a.manifest_dir, pkg)}"

    if pkg in spec["from_ab"]:
        return manifest_from_ab(spec["from_ab"][pkg]), "extracted from .ab"

    if pkg in spec["apk"] or pkg in a.pull_apk:
        apk = spec["apk"].get(pkg) or pull_apk(pkg)
        vc = spec["version_code"].get(pkg)
        if vc is None:
            try:
                vc = apk_info(apk)[1]
            except Exception:
                vc = None
        if vc is None:
            if not device_present():
                raise RuntimeError(f"{pkg}: need --version-code {pkg}=N (no device)")
            vc = version_code(pkg)
        return (synth_manifest(pkg, vc, a.platform, cert_der_from_apk(apk)),
                f"synthesised from {apk}, versionCode {vc}")

    if a.harvest and device_present():
        return harvest_manifest(pkg, a.keep_ab), "harvested via adb backup"

    raise RuntimeError(
        f"no manifest for {pkg}. Give one of:\n"
        f"  --manifest {pkg}=FILE     (from a previous backup)\n"
        f"  --from-ab  {pkg}=FILE.ab  (extract from a real backup)\n"
        f"  --apk      {pkg}=app.apk --version-code {pkg}=N   (synthesise)\n"
        f"  --pull-apk {pkg}          (pull the installed APK, then synthesise)\n"
        f"  --harvest                 (run adb backup now)")


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--locres", required=True, help="Game.locres to ship")
    ap.add_argument("--pkg", action="append", default=[], help="target package (repeatable)")
    ap.add_argument("-o", "--out", default="locres-restore.ab")
    ap.add_argument("--dest", default=DEFAULT_DEST,
                    help="path inside the package data dir (default: %(default)s)")
    ap.add_argument("--platform", type=int, default=DEFAULT_PLATFORM,
                    help="sdk int written into synthesised manifests")
    ap.add_argument("--manifest-dir", default=os.path.join(HERE, "manifests"))
    ap.add_argument("--manifest", action="append", default=[], metavar="PKG=FILE")
    ap.add_argument("--from-ab", action="append", default=[], metavar="PKG=FILE")
    ap.add_argument("--apk", action="append", default=[], metavar="[PKG=]FILE",
                    help="APK to take the signer (and versionCode) from; the package "
                         "name is read from the APK when PKG= is omitted")
    ap.add_argument("--version-code", action="append", default=[], metavar="PKG=N")
    ap.add_argument("--pull-apk", action="append", default=[], metavar="PKG")
    ap.add_argument("--harvest", action="store_true",
                    help="run adb backup for packages with no manifest source")
    ap.add_argument("--keep-ab", action="store_true", help="keep harvested .ab files")
    ap.add_argument("--no-cache", action="store_true", help="ignore cached manifests")
    a = ap.parse_args()

    spec = {"manifest": {}, "from_ab": {}, "apk": {}, "version_code": {}}
    for item in a.manifest + a.from_ab:
        if "=" not in item:
            ap.error(f"wants PKG=VALUE, got {item!r}")
        k, v = item.split("=", 1)
        spec["manifest" if item in a.manifest else "from_ab"][k] = v
    for item in a.version_code:
        if "=" not in item:
            ap.error(f"--version-code wants PKG=N, got {item!r}")
        k, v = item.split("=", 1)
        spec["version_code"][k] = int(v)
    for item in a.apk:
        # "--apk app.apk" works too: package + versionCode are read from the APK
        if "=" in item:
            k, v = item.split("=", 1)
            spec["apk"][k] = v
        else:
            pkg, vc = apk_info(item)
            spec["apk"][pkg] = item
            spec["version_code"].setdefault(pkg, vc)
            print(f"  detected {os.path.basename(item)}: {pkg} (versionCode {vc})")

    pkgs = a.pkg or DEFAULT_PKGS
    for pkg in (list(spec["manifest"]) + list(spec["from_ab"]) +
                list(spec["apk"]) + list(spec["version_code"]) + a.pull_apk):
        if pkg not in pkgs:
            pkgs.append(pkg)

    if not os.path.isfile(a.locres):
        ap.error(f"locres not found: {a.locres}")

    manifests = {}
    for pkg in pkgs:
        data, how = resolve_manifest(pkg, a, spec)
        manifests[pkg] = data
        print(f"  {pkg}: manifest {len(data)} B ({how})")
        if how.startswith(("synthesised", "harvested")) and not a.no_cache:
            print(f"      cached -> {write_cache(a.manifest_dir, pkg, data)}")

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for pkg, man in manifests.items():
            write_section(tar, pkg, man, [(a.locres, a.dest)])
    raw = tar_buf.getvalue()

    with open(a.out, "wb") as f:
        f.write(HEADER)
        # single zlib stream (RFC1950) over the whole tar - matches adb backup
        f.write(zlib.compress(raw, 9))
    print(f"wrote {a.out}: {len(raw)} B tar -> {os.path.getsize(a.out)} B archive "
          f"[{', '.join(manifests)}]")
    print(f"restore with: adb restore {os.path.abspath(a.out)}")


if __name__ == "__main__":
    sys.exit(main())
