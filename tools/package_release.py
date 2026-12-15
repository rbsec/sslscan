#!/usr/bin/env python3
"""Packs a release archive: the binary, the documentation and the licenses, and nothing else.

  package_release.py <version> <platform> <binary> <output directory> <name>=<license file>...

Writes sslscan-pqc-<version>-<platform>.tar.gz, or .zip for Windows.
"""
import io
import os
import pathlib
import sys
import tarfile
import time
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main():
    if len(sys.argv) < 6:
        sys.exit(__doc__)
    version, platform, binary, out = sys.argv[1:5]
    name = f"sslscan-pqc-{version}-{platform}"
    windows = platform.startswith("windows")
    mtime = int(os.environ.get("SOURCE_DATE_EPOCH") or time.time())  # The time of the commit, so a rebuild can be compared.

    files = [("sslscan.exe" if windows else "sslscan", pathlib.Path(binary), 0o755)]
    files += [(doc, ROOT / doc, 0o644) for doc in ("LICENSE", "README.md", "Changelog", "sslscan.1")]
    for arg in sys.argv[5:]:
        title, _, path = arg.partition("=")
        files.append((f"licenses/{title}.txt", pathlib.Path(path), 0o644))

    pathlib.Path(out).mkdir(parents=True, exist_ok=True)
    archive = pathlib.Path(out) / (name + (".zip" if windows else ".tar.gz"))
    if windows:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            for path, source, mode in files:
                info = zipfile.ZipInfo(f"{name}/{path}", time.gmtime(mtime)[:6])
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o100000 | mode) << 16
                z.writestr(info, source.read_bytes())
    else:
        with tarfile.open(archive, "w:gz") as t:
            for path, source, mode in files:
                data = source.read_bytes()
                info = tarfile.TarInfo(f"{name}/{path}")
                info.size, info.mode, info.mtime = len(data), mode, mtime
                t.addfile(info, io.BytesIO(data))
    print(archive)


if __name__ == "__main__":
    main()
