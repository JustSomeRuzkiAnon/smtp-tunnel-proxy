"""Download the known Windows amd64 full-tunnel binaries for local builds."""

import hashlib
from io import BytesIO
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile


DEST = Path(__file__).resolve().parents[1] / "tun2socks"
ASSETS = (
    (
        "https://github.com/xjasonlyu/tun2socks/releases/download/v2.5.2/tun2socks-windows-amd64.zip",
        "tun2socks-windows-amd64.exe",
        "tun2socks.exe",
        "90547fe071fe471b02da83dd150b5db7ce02454797e7f288d489b1ff0c4dd67c",
    ),
    (
        "https://www.wintun.net/builds/wintun-0.14.1.zip",
        "wintun/bin/amd64/wintun.dll",
        "wintun.dll",
        "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
    ),
)


def main():
    DEST.mkdir(exist_ok=True)
    for url, member, name, checksum in ASSETS:
        path = DEST / name
        if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == checksum:
            continue
        with urlopen(url, timeout=45) as response:
            archive = response.read()
        with ZipFile(BytesIO(archive)) as source:
            data = source.read(member)
        if hashlib.sha256(data).hexdigest() != checksum:
            raise SystemExit(f"Unexpected SHA-256 for {name}")
        pending = path.with_suffix(".part")
        pending.write_bytes(data)
        pending.replace(path)


if __name__ == "__main__":
    main()
