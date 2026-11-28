"""Fetch the pinned official Windows split-tunnel engine for local builds."""

import hashlib
from pathlib import Path
from urllib.request import urlretrieve
from zipfile import ZipFile

VERSION = "1.14.4"
ARCHIVE = f"sing-box-{VERSION}-windows-amd64"
SHA256 = "99185d75d314a07dbba4a130c8ad986cbeb629a07927975636b341ca61f991df"
RELEASE = f"https://github.com/SagerNet/sing-box/releases/download/v{VERSION}"
DEST = Path(__file__).resolve().parents[1] / "build" / ARCHIVE


def main():
    DEST.mkdir(parents=True, exist_ok=True)
    archive = DEST / f"{ARCHIVE}.zip"
    if not archive.is_file():
        pending = archive.with_suffix(".part")
        urlretrieve(f"{RELEASE}/{archive.name}", pending)
        if hashlib.sha256(pending.read_bytes()).hexdigest() != SHA256:
            pending.unlink()
            raise SystemExit("Unexpected sing-box release checksum")
        pending.replace(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise SystemExit(f"Unexpected sing-box release checksum: {archive}")
    with ZipFile(archive) as source:
        for entry in source.namelist():
            path = Path(entry)
            if path.parent.name == ARCHIVE and path.suffix.lower() in (".exe", ".dll"):
                (DEST / path.name).write_bytes(source.read(entry))
    if not (DEST / "sing-box.exe").is_file():
        raise SystemExit("sing-box.exe is missing from the verified archive")
    print(DEST)


if __name__ == "__main__":
    main()
