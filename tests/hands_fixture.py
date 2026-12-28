"""Synthetic Hub and maslow-hands packages for the Hands provenance checks.

Plain tar archives stand in for zstd packages: bsdtar and the tools detect the format by
content. Loaded by path from the test files, so it needs no sys.path setup.
"""
import hashlib
import io
import json
import tarfile

HUB_HANDS = "usr/share/maslow-hub/hands/"
SOURCE_JSON = "usr/share/maslow-hands/source.json"
COMMIT = "9" * 40
ARCHIVE = "8" * 64


def tar_bytes(entries):
    """entries: (name, bytes) for regular files, (name, None) for a directory."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for name, payload in entries:
            info = tarfile.TarInfo(name)
            if payload is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
    return stream.getvalue()


def pkginfo(name, release):
    return f"pkgname = {name}\npkgver = {release}\narch = any\n".encode()


def hands_package(version="0.1.0-5", commit=COMMIT, archive=ARCHIVE, mode="pinned-archive", reviewed=True):
    source = {"schema": 1, "package": "maslow-hands", "version": version, "mode": mode,
              "sourceCommit": commit, "archiveSha256": archive, "reviewed": reviewed}
    return tar_bytes([(".PKGINFO", pkginfo("maslow-hands", version)),
                      (SOURCE_JSON, json.dumps(source, sort_keys=True).encode()),
                      ("usr/lib/maslow-hands/package.json", b"{}")])


def hands_bundle(version="0.1.0-5", package=None, **source):
    """The Hub's Hands bundle files and the review summary build-candidate reports for them."""
    package = hands_package(version, **source) if package is None else package
    filename = f"maslow-hands-{version}-any.pkg.tar.zst"
    record = {"name": "maslow-hands", "version": version, "filename": filename,
              "sha256": hashlib.sha256(package).hexdigest(), "size": len(package)}
    manifest = (json.dumps({"schemaVersion": 1, "packages": [record]}, indent=2) + "\n").encode()
    files = {"manifest.json": manifest, "packages/" + filename: package}
    summary = {"version": version, "sourceRepository": "letsgomaslow/maslow-os", "sourceCommit": COMMIT,
               "archiveSha256": ARCHIVE, "package": {key: record[key] for key in ("filename", "sha256", "size")},
               "manifestSha256": hashlib.sha256(manifest).hexdigest()}
    return files, summary


def hub_package(path, release, hands=None, extra=()):
    """Write a Hub package carrying `hands` (bundle files) under its Hands directory."""
    entries = [(".PKGINFO", pkginfo("maslow-hub", release)), ("usr/share/maslow-hub/", None)]
    if hands is not None:
        entries += [(HUB_HANDS, None), (HUB_HANDS + "packages/", None)]
        entries += [(HUB_HANDS + name, data) for name, data in hands.items()]
    entries += list(extra)
    path.write_bytes(tar_bytes(entries))
    return path
