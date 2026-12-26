#!/usr/bin/python3
"""Sign an approved Hub candidate; publish immutable assets only with --publish.

Channel promotion is a separate operation. No code from the candidate is run.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "renew"))
from signing import canonical, check_private_key, sign, verify, write_atomic

REPOSITORY = "letsgomaslow/maslow-releases"
SEMVER = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
SHA256 = r"[0-9a-f]{64}"
PKGREL = r"[1-9][0-9]*"
# Schema 1 reviews predate pkgrel and Hands: their release was always "-1".
REVIEW_FIELDS = {1: {"schemaVersion", "version", "package", "source", "recipe", "notes", "voice", "buildImage"}}
REVIEW_FIELDS[2] = REVIEW_FIELDS[1] | {"release", "hands"}
REFRESH_FIELDS = {"sequence", "generatedAt", "expiresAt"}
HANDS_PREFIX = "usr/share/maslow-hub/hands/"
HANDS_SOURCE = "usr/share/maslow-hands/source.json"
MAX_PAYLOAD = 2 * 1024**3


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def regular_files(package: Path, wanted, limit: int = MAX_PAYLOAD) -> dict[str, bytes]:
    """The regular members whose names `wanted` selects, read without extracting or running anything.

    bsdtar re-emits the (zstd) package as a plain tar stream, so member types can be checked:
    anything selected that is not a directory or a regular file is refused.
    """
    files: dict[str, bytes] = {}
    with tempfile.TemporaryFile() as errors, \
            subprocess.Popen(["bsdtar", "-cf", "-", "@" + str(package)], stdout=subprocess.PIPE, stderr=errors) as process:
        try:
            total = 0
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                for member in archive:
                    name = member.name[2:] if member.name.startswith("./") else member.name
                    if not wanted(name) or member.isdir():
                        continue
                    require(member.isfile() and name not in files, f"Package member {name} must be a unique regular file")
                    total += member.size
                    require(total <= limit, "Package payload exceeds its size bound")
                    files[name] = archive.extractfile(member).read()
        except tarfile.TarError as error:
            raise ValueError("Cannot read package contents") from error
        finally:
            process.stdout.close()
        require(process.wait() == 0, "Cannot read package contents")
    return files


def check_hands(package: Path, hands: dict | None) -> None:
    """The Hands provenance the owner approves must be the Hands build the package carries.

    The Hub's manifest.json and maslow-hands package must match the review byte for byte, and
    the source.json inside that package must name the reviewed commit and pinned archive.
    """
    found = regular_files(package, lambda name: name.startswith(HANDS_PREFIX) or name == HANDS_PREFIX[:-1])
    payload = {name[len(HANDS_PREFIX):]: data for name, data in found.items()}
    if hands is None:
        require(not found, "Package carries a Hands payload that the review does not show")
        return
    bundled = hands["package"]
    member = "packages/" + bundled["filename"]
    require(set(payload) == {"manifest.json", member}, "Package Hands payload does not match the reviewed Hands package")
    require(hashlib.sha256(payload["manifest.json"]).hexdigest() == hands["manifestSha256"],
            "Package Hands manifest does not match review")
    try:
        manifest = json.loads(payload["manifest.json"])
    except ValueError as error:
        raise ValueError("Package Hands manifest is not JSON") from error
    record = {"name": "maslow-hands", "version": hands["version"], **bundled}
    require(isinstance(manifest, dict) and manifest.get("schemaVersion") == 1 and manifest.get("packages") == [record],
            "Package Hands manifest does not name the reviewed Hands package")
    data = payload[member]
    require(len(data) == bundled["size"] and hashlib.sha256(data).hexdigest() == bundled["sha256"],
            "Bundled Hands package bytes do not match review")
    with tempfile.NamedTemporaryFile(suffix=".pkg.tar.zst") as inner:
        inner.write(data)
        inner.flush()
        files = regular_files(Path(inner.name), lambda name: name in {".PKGINFO", HANDS_SOURCE}, 1024**2)
    fields: dict[str, list[str]] = {}
    for line in files.get(".PKGINFO", b"").decode("utf-8", "replace").splitlines():
        if " = " in line:
            key, item = line.split(" = ", 1)
            fields.setdefault(key, []).append(item)
    for key, expected in (("pkgname", "maslow-hands"), ("pkgver", hands["version"]), ("arch", "any")):
        require(fields.get(key) == [expected], f"Bundled Hands package {key} does not match review")
    try:
        source = json.loads(files.get(HANDS_SOURCE, b""))
    except ValueError as error:
        raise ValueError("Bundled Hands package has no readable source.json") from error
    require(isinstance(source, dict) and source.get("package") == "maslow-hands" and source.get("version") == hands["version"]
            and source.get("mode") == "pinned-archive" and source.get("reviewed") is True,
            "Bundled Hands package was not built from the pinned reviewed archive")
    require(source.get("sourceCommit") == hands["sourceCommit"] and source.get("archiveSha256") == hands["archiveSha256"],
            "Bundled Hands source commit or archive does not match review")


def load_review(path: Path, package: Path) -> dict:
    require(path.stat().st_size <= 65536, "Review metadata is too large")
    value = json.loads(path.read_text())
    require(isinstance(value, dict) and value.get("schemaVersion") in REVIEW_FIELDS
            and set(value) == REVIEW_FIELDS[value["schemaVersion"]],
            "Review must contain only the allowlisted public provenance fields")
    require(isinstance(value["version"], str)
            and re.fullmatch(SEMVER, value["version"]) is not None, "Invalid candidate version")
    release = value.get("release", value["version"] + "-1")
    require(isinstance(release, str) and re.fullmatch(re.escape(value["version"]) + "-" + PKGREL, release) is not None,
            "Candidate release must be the reviewed version plus a package release")
    expected_name = f"maslow-hub-{release}-any.pkg.tar.zst"
    info = value["package"]
    require(isinstance(info, dict) and set(info) == {"filename", "sha256", "size"}, "Invalid package review")
    require(package.is_file() and not package.is_symlink() and package.name == expected_name
            and info["filename"] == expected_name, "Candidate filename does not match the reviewed version")
    require(type(info["size"]) is int and 0 < info["size"] <= 2 * 1024**3
            and package.stat().st_size == info["size"], "Candidate size does not match review")
    require(isinstance(info["sha256"], str) and re.fullmatch(SHA256, info["sha256"]) is not None
            and digest(package) == info["sha256"], "Candidate checksum does not match review")
    for field, repository in (("source", "letsgomaslow/maslow-hub"), ("recipe", "letsgomaslow/maslow-os-pkgs")):
        provenance = value[field]
        require(isinstance(provenance, dict) and set(provenance) == {"repository", "commit"}
                and provenance["repository"] == repository and isinstance(provenance["commit"], str)
                and re.fullmatch(r"[0-9a-f]{40}", provenance["commit"]) is not None, f"Invalid {field} provenance")
    voice = value["voice"]
    require(isinstance(voice, dict) and set(voice) == {"sourceVersion", "sourceSha256", "manifestSha256"}
            and voice["sourceVersion"] == "0.3.2"
            and voice["sourceSha256"] == "7cbd9494df66526834a73bc390179c596f18db2e8125694c5b5ba24c1d9ed1ab"
            and isinstance(voice["manifestSha256"], str)
            and re.fullmatch(SHA256, voice["manifestSha256"]) is not None, "Invalid Voice donor provenance")
    hands = value.get("hands")
    if hands is not None:
        require(isinstance(hands, dict) and set(hands) == {"version", "sourceRepository", "sourceCommit", "archiveSha256",
                                                           "package", "manifestSha256"}
                and isinstance(hands["version"], str) and re.fullmatch(SEMVER + "-" + PKGREL, hands["version"]) is not None
                and hands["sourceRepository"] == "letsgomaslow/maslow-os"
                and isinstance(hands["sourceCommit"], str) and re.fullmatch(r"[0-9a-f]{40}", hands["sourceCommit"]) is not None
                and all(isinstance(hands[key], str) and re.fullmatch(SHA256, hands[key]) is not None
                        for key in ("archiveSha256", "manifestSha256")), "Invalid Hands provenance")
        bundled = hands["package"]
        require(isinstance(bundled, dict) and set(bundled) == {"filename", "sha256", "size"}
                and bundled.get("filename") == f"maslow-hands-{hands['version']}-any.pkg.tar.zst"
                and isinstance(bundled["sha256"], str) and re.fullmatch(SHA256, bundled["sha256"]) is not None
                and type(bundled["size"]) is int and 0 < bundled["size"] <= 1024**3, "Invalid bundled Hands package")
    require(isinstance(value["buildImage"], str)
            and re.fullmatch(r"archlinux@sha256:" + SHA256, value["buildImage"]) is not None, "Build image must be pinned")
    require(isinstance(value["notes"], list) and 1 <= len(value["notes"]) <= 20
            and all(isinstance(note, str) and 1 <= len(note) <= 2000
                    and not any(ord(c) < 32 for c in note) for note in value["notes"]), "Invalid public release notes")
    # Read one metadata member without extracting or running package scripts.
    with subprocess.Popen(["bsdtar", "-xOf", str(package), ".PKGINFO"],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        raw = process.stdout.read(65537)
        if len(raw) > 65536:
            process.kill()
            raise ValueError("Package metadata is too large")
        require(process.wait() == 0, "Cannot read package metadata")
    pkginfo = raw.decode("utf-8")
    fields: dict[str, list[str]] = {}
    for line in pkginfo.splitlines():
        if " = " in line:
            key, item = line.split(" = ", 1)
            fields.setdefault(key, []).append(item)
    for key, expected in (("pkgname", "maslow-hub"), ("pkgver", release), ("arch", "any")):
        require(fields.get(key) == [expected], f"Package {key} does not match reviewed candidate")
    check_hands(package, value.get("hands"))
    return value


def verified_metadata(channel: Path, name: str, public_key: Path) -> dict:
    source, signature = channel / name, channel / (name + ".sig")
    require(source.stat().st_size <= 1024 * 1024, "Channel metadata is too large")
    require(verify(public_key, source, signature), f"Existing {name} signature is invalid")
    value = json.loads(source.read_text())
    require(isinstance(value, dict) and value.get("schemaVersion") == 1 and value.get("channel") == "staging"
            and type(value.get("sequence")) is int and value["sequence"] >= 1, "Unsupported channel metadata")
    return value


def next_metadata(channel: Path, public_key: Path, review: dict, now: dt.datetime) -> tuple[dict, dict]:
    manifest = verified_metadata(channel, "manifest.json", public_key)
    catalog = verified_metadata(channel, "catalog.json", public_key)
    require(catalog.get("kind") == "catalog" and isinstance(catalog.get("items"), list), "Invalid catalog")
    releases = manifest.get("releases")
    require(isinstance(releases, list) and len(releases) > 0, "Existing rollback releases are required")
    versions = [item.get("version") for item in releases if isinstance(item, dict)]
    require(len(versions) == len(releases) and all(isinstance(v, str) and re.fullmatch(SEMVER, v) for v in versions)
            and len(set(versions)) == len(versions), "Invalid existing release versions")
    version_tuple = lambda v: tuple(map(int, v.split(".")))
    require(version_tuple(review["version"]) > max(map(version_tuple, versions)), "Candidate must be a new higher version")
    info = review["package"]
    require(all(item.get("sha256") != info["sha256"] for item in releases), "Candidate checksum already exists")
    url = f"https://github.com/{REPOSITORY}/releases/download/sha256-{info['sha256']}/{info['filename']}"
    release = {"version": review["version"], "sha256": info["sha256"], "packageSize": info["size"],
               "packageUrl": url, "signatureUrl": url + ".signature", "notes": review["notes"],
               "compatibility": {"architectures": ["x86_64"], "minHelperInterface": 1, "minRuntimeInterface": 1}}
    require(now.tzinfo is not None, "Publication time must include timezone")
    for value in (manifest, catalog):
        value.update(sequence=value["sequence"] + 1,
                     generatedAt=now.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                     expiresAt=(now + dt.timedelta(days=30)).astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z"))
    manifest["releases"] = releases + [release]
    return manifest, catalog


def gh_json(endpoint: str) -> object:
    return json.loads(subprocess.run(["gh", "api", endpoint], capture_output=True, text=True, check=True).stdout)


class SecureRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(newurl.startswith("https://"), "Insecure artifact redirect rejected")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def verify_anonymous(url: str, expected: Path) -> None:
    # No GitHub token or other authentication is passed to the public endpoint.
    opener = urllib.request.build_opener(SecureRedirect())
    actual = hashlib.sha256()
    size = 0
    with opener.open(url, timeout=60) as response:
        require(response.geturl().startswith("https://"), "Insecure artifact URL")
        while block := response.read(1024 * 1024):
            size += len(block)
            require(size <= expected.stat().st_size, "Published artifact is larger than expected")
            actual.update(block)
    require(size == expected.stat().st_size and actual.hexdigest() == digest(expected), "Published bytes differ from approved artifact")


def publish_assets(artifacts: Path, review: dict) -> None:
    identity = gh_json(f"repos/{REPOSITORY}")
    require(identity.get("full_name") == REPOSITORY and identity.get("private") is False, "Distribution repository must be public")
    require(gh_json(f"repos/{REPOSITORY}/immutable-releases").get("enabled") is True, "Enable immutable releases before publication")
    tag = "sha256-" + review["package"]["sha256"]
    result = subprocess.run(["gh", "api", f"repos/{REPOSITORY}/releases?per_page=100", "--paginate", "--slurp"],
                            capture_output=True, text=True, check=True)
    existing = [item for page in json.loads(result.stdout) for item in page if item["tag_name"] == tag]
    require(not existing, "Release already exists; inspect it manually. No assets or drafts are overwritten")
    refs = gh_json(f"repos/{REPOSITORY}/git/matching-refs/tags/{tag}")
    require(not any(item["ref"] == f"refs/tags/{tag}" for item in refs), "Checksum tag already exists; manual recovery required")
    names = [review["package"]["filename"], review["package"]["filename"] + ".signature", "review.json"]
    subprocess.run(["gh", "release", "create", tag, *[str(artifacts / name) for name in names],
                    "--repo", REPOSITORY, "--draft", "--title", f"Maslow Hub {review['version']}",
                    "--notes", "\n".join(review["notes"]) + f"\n\nSHA-256: {review['package']['sha256']}"], check=True)
    subprocess.run(["gh", "release", "edit", tag, "--repo", REPOSITORY, "--draft=false", "--latest=false"], check=True)
    published = gh_json(f"repos/{REPOSITORY}/releases/tags/{tag}")
    require(published.get("draft") is False and published.get("immutable") is True, "Published release is not immutable")
    for name in names:
        verify_anonymous(f"https://github.com/{REPOSITORY}/releases/download/{tag}/{name}", artifacts / name)


def prepare(package: Path, review_path: Path, channel: Path, public_key: Path,
            private_key: Path, output: Path, publish: bool = False, now: dt.datetime | None = None) -> dict:
    require(not output.exists(), "Output already exists; preserve previous evidence and choose a new directory")
    check_private_key(private_key)
    review = load_review(review_path, package)
    manifest, catalog = next_metadata(channel, public_key, review, now or dt.datetime.now(dt.timezone.utc))
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".hub-publication-", dir=output.parent) as temporary:
        stage = Path(temporary)
        artifacts = stage / "artifacts"
        artifacts.mkdir()
        target = artifacts / package.name
        shutil.copyfile(package, target)
        require(digest(target) == review["package"]["sha256"], "Candidate changed while staging")
        signature = artifacts / (package.name + ".signature")
        sign(private_key, target, signature)
        require(verify(public_key, target, signature), "Signing key does not match pinned public key")
        write_atomic(artifacts, "review.json", canonical(review))
        # Check all signatures before any external write; expose output only after delivery succeeds.
        site = stage / "channel"
        site.mkdir()
        for name, value in (("manifest.json", manifest), ("catalog.json", catalog)):
            path = write_atomic(site, name, canonical(value))
            signature = site / (name + ".sig")
            sign(private_key, path, signature)
            require(verify(public_key, path, signature), f"New {name} signature is invalid")
        if publish:
            publish_assets(artifacts, review)
        shutil.copytree(stage, output)
    return {"published": publish, "channel": "staging", "sequence": manifest["sequence"],
            "version": review["version"], "sha256": review["package"]["sha256"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "review", "channel-dir", "public-key", "private-key", "output-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--publish", action="store_true")
    args = parser.parse_args()
    try:
        print(json.dumps(prepare(args.package, args.review, args.channel_dir, args.public_key,
                                 args.private_key, args.output_dir, args.publish), sort_keys=True))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Candidate publication rejected: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
