"""Validate the complete set of release archives before publishing it."""

import json
import os
from pathlib import Path, PurePosixPath
import struct
import sys
from zipfile import BadZipFile, ZipFile


def validate_architecture(data: bytes, platform: str, name: str) -> None:
    os_name, architecture = platform.split("-")
    is_arm = architecture == "aarch64"
    if os_name == "linux" and data.startswith(b"\x7fELF\x02\x01"):
        actual = struct.unpack_from("<H", data, 18)[0]
        expected = 183 if is_arm else 62
    elif os_name == "macos" and data.startswith(b"\xcf\xfa\xed\xfe"):
        actual = struct.unpack_from("<I", data, 4)[0]
        expected = 0x0100000C if is_arm else 0x01000007
    elif os_name == "windows" and data.startswith(b"MZ"):
        header = struct.unpack_from("<I", data, 0x3C)[0]
        if data[header:header + 4] != b"PE\0\0":
            raise ValueError(f"{name}: missing PE header")
        actual = struct.unpack_from("<H", data, header + 4)[0]
        expected = 0xAA64 if is_arm else 0x8664
    else:
        raise ValueError(f"{name}: wrong binary format for {platform}")
    if actual != expected:
        raise ValueError(f"{name}: wrong architecture for {platform}")


def validate_archive(archive: Path, plugin: dict, platform: str) -> None:
    os_name = platform.split("-")[0]
    extension = {"linux": ".so", "macos": ".dylib", "windows": ".dll"}[os_name]
    worker_extension = ".exe" if os_name == "windows" else ""
    root = PurePosixPath(plugin["name"])
    worker = root / "ida-feeds-support" / f"ida-feeds-worker{worker_extension}"
    manifest = root / "ida-plugin.json"
    binary = root / f"{plugin['entryPoint']}{extension}"
    expected_files = {
        str(manifest),
        str(binary),
        str(root / "README.md"),
        str(root / "ida-feeds-support/rust-git-tags.json"),
        str(worker),
    }

    with ZipFile(archive) as package:
        entries = [info.filename for info in package.infolist() if not info.is_dir()]
        if len(entries) != len(expected_files) or set(entries) != expected_files:
            raise ValueError(f"{archive.name}: unexpected archive contents: {entries}")
        if bad_file := package.testzip():
            raise ValueError(f"{archive.name}: CRC check failed for {bad_file}")
        worker_mode = package.getinfo(str(worker)).external_attr >> 16
        if os_name != "windows" and not worker_mode & 0o111:
            raise ValueError(f"{archive.name}: worker has no execute permission")

        for executable in (binary, worker):
            validate_architecture(package.read(str(executable)), platform, str(executable))

        packaged_plugin = json.loads(package.read(str(manifest)))["plugin"]
        if packaged_plugin != {**plugin, "platforms": [platform]}:
            raise ValueError(f"{archive.name}: manifest does not match {platform} and the source manifest")


def main(directory: Path) -> None:
    source = Path(__file__).resolve().parent.parent / "ida-plugin.json"
    plugin = json.loads(source.read_text(encoding="utf-8"))["plugin"]
    tag = os.environ.get("GITHUB_REF", "").removeprefix("refs/tags/")
    if os.environ.get("GITHUB_REF_TYPE") == "tag" and tag != f"v{plugin['version']}":
        raise ValueError(f"Tag {tag!r} does not match plugin version {plugin['version']}")

    suffixes = {"aarch64": "arm64", "x86_64": "x64"}
    expected = {}
    for platform in plugin["platforms"]:
        os_name, architecture = platform.split("-")
        expected[f"ida-feeds-{os_name}-{suffixes[architecture]}.zip"] = platform

    actual = {path.name for path in directory.glob("*.zip")}
    if actual != expected.keys():
        missing = sorted(expected.keys() - actual)
        unexpected = sorted(actual - expected.keys())
        raise ValueError(f"Release archive mismatch. Missing: {missing}. Unexpected: {unexpected}.")
    for name, platform in expected.items():
        validate_archive(directory / name, plugin, platform)
        print(f"Validated {name}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"Usage: {sys.argv[0]} ARCHIVE_DIRECTORY")
    try:
        main(Path(sys.argv[1]))
    except (BadZipFile, OSError, ValueError, struct.error) as error:
        sys.exit(str(error))
