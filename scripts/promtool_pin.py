"""Install the checksum-pinned promtool used by the gateway regression."""

import argparse
import hashlib
from pathlib import Path
import platform
import shutil
import tarfile
import tempfile
import urllib.request
import zipfile

VERSION = "3.13.0"
ARCHIVES = {
    "Linux": (
        "linux-amd64.tar.gz",
        "744d93324cc024d82089921737bd797474d7f1e5dbbfd1c6b387bad258538cb9",
    ),
    "Windows": (
        "windows-amd64.zip",
        "5c8ef64529833eab5301944020a92a88b1e2d6d4e367f2c4685d8b05db0f3de3",
    ),
}


def install(output):
    system = platform.system()
    if system not in ARCHIVES or platform.machine().lower() not in {"amd64", "x86_64"}:
        raise ValueError("pinned promtool requires Linux or Windows amd64")
    suffix, expected = ARCHIVES[system]
    release = f"prometheus-{VERSION}.{suffix}"
    url = f"https://github.com/prometheus/prometheus/releases/download/v{VERSION}/{release}"
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        archive = Path(folder) / release
        with (
            urllib.request.urlopen(url, timeout=60) as source,
            archive.open("wb") as dest,
        ):
            shutil.copyfileobj(source, dest)
        with archive.open("rb") as data:
            if hashlib.file_digest(data, "sha256").hexdigest() != expected:
                raise ValueError("promtool archive checksum mismatch")
        if system == "Windows":
            with zipfile.ZipFile(archive) as package:
                output.write_bytes(
                    package.read(release.removesuffix(".zip") + "/promtool.exe")
                )
        else:
            with tarfile.open(archive) as package:
                member = package.getmember(
                    release.removesuffix(".tar.gz") + "/promtool"
                )
                if not member.isfile():
                    raise ValueError("pinned promtool member is not a file")
                output.write_bytes(package.extractfile(member).read())
            output.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    install(parser.parse_args().output)
