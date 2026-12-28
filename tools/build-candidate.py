#!/usr/bin/python3
"""Build a review-only Hub candidate from exact source and recipe commits.

No signing credentials are consumed. The optional Voice bundle is retained
byte-for-byte from the authenticated 0.3.2 package, never rebuilt here. When
the recipe commit carries pkgbuilds/maslow-hands, maslow-hands is built first
from the maslow-os archive that recipe pins and the Hub carries it as its
Hands bundle. Package releases (pkgver-pkgrel) come from the recipe and the
built archives, never an assumed "-1".
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit


TRUST_SHA256 = "daacaa5aac138710a3950097b29a05abd3f69c9a8efad512321c45f3103d1ee4"
VOICE_SOURCE_SHA256 = "7cbd9494df66526834a73bc390179c596f18db2e8125694c5b5ba24c1d9ed1ab"
VOICE_PREFIX = "usr/share/maslow-hub/voice/"
HANDS_PREFIX = "usr/share/maslow-hub/hands/"
HANDS_RECIPE = "pkgbuilds/maslow-hands"
HANDS_REPOSITORY = "letsgomaslow/maslow-os"
RELEASE = r"[0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]*"
MAX_PACKAGE = 1024 ** 3
# The image's ordinary user. The Hub's tests run as this user, never root, with
# a /run/user/<uid> runtime directory like a Maslow OS login session.
BUILDER_UID = 1000


class BuildError(Exception):
    pass


def run(argv, **kwargs):
    # Public Actions logs must not receive private test tracebacks or source.
    # Failures report the command/status only; captured output stays ephemeral.
    if "capture_output" not in kwargs and "stdout" not in kwargs:
        kwargs["capture_output"] = True
    elif "stdout" in kwargs and "stderr" not in kwargs:
        kwargs["stderr"] = subprocess.PIPE
    return subprocess.run(argv, check=True, timeout=kwargs.pop("timeout", 120), **kwargs)


def run_logged(argv, log, label, timeout):
    """Run one container step. A local release run (log set) keeps the step's
    combined output in its run folder so a failure can be diagnosed there; a
    public Actions run (no log) keeps it captured, as run() does."""
    if log is None:
        return run(argv, timeout=timeout)
    try:
        with Path(log).open("wb") as stream:
            return run(argv, stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.CalledProcessError as error:
        raise BuildError(f"{label} failed with exit status {error.returncode}; its output is in {log}") from error
    except subprocess.TimeoutExpired as error:
        raise BuildError(f"{label} timed out after {timeout} seconds; its output is in {log}") from error


def checks_container(image, source, script, uid=BUILDER_UID, hands=None):
    """The Hub test container: offline, no capabilities, read-only source, and the
    image's ordinary user with a private tmpfs runtime directory (no root). A Hands
    Hub also gets the pinned maslow-os archive, read-only, for its engine contract tests."""
    mounts = ["--mount", f"type=bind,src={source},dst=/inputs/source,readonly"]
    if hands:
        mounts += ["--mount", f"type=bind,src={hands},dst=/inputs/hands-source.tar,readonly"]
    return ["docker", "run", "--rm", "--platform", "linux/amd64", "--network", "none", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", f"{uid}:{uid}",
            "--tmpfs", f"/run/user/{uid}:rw,nosuid,nodev,mode=0700,uid={uid},gid={uid}", *mounts,
            "--mount", f"type=bind,src={script},dst=/build-candidate.py,readonly",
            image, "python", "/build-candidate.py", "--inside-container-checks"]


def hands_engine(archive, output):
    """Unpack only maslow-os/hands from the pinned archive; return the engine directory."""
    with tarfile.open(archive) as source:
        members = [member for member in source.getmembers() if member.name.startswith("maslow-os/hands/")]
        if not any(member.name == "maslow-os/hands/package.json" for member in members):
            raise BuildError("Hands archive has no maslow-os/hands engine")
        source.extractall(output, members=members, filter="data")
    return output / "maslow-os/hands"


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_signature(public_key, payload, signature):
    result = run(["openssl", "pkey", "-pubin", "-in", str(public_key), "-outform", "DER"], capture_output=True)
    if hashlib.sha256(result.stdout).hexdigest() != TRUST_SHA256:
        raise BuildError("public key does not match the pinned release fingerprint")
    run(["openssl", "dgst", "-sha256", "-verify", str(public_key), "-signature", str(signature), str(payload)], capture_output=True)


def donor_record(channel_dir, public_key):
    manifest = channel_dir / "manifest.json"
    verify_signature(public_key, manifest, channel_dir / "manifest.json.sig")
    value = json.loads(manifest.read_text())
    records = [item for item in value["releases"] if item["version"] == "0.3.2"]
    if value.get("channel") != "staging" or len(records) != 1:
        raise BuildError("signed staging manifest must contain one 0.3.2 Voice donor")
    record = records[0]
    if record["sha256"] != VOICE_SOURCE_SHA256 or type(record["packageSize"]) is not int or not 0 < record["packageSize"] <= MAX_PACKAGE:
        raise BuildError("Voice donor does not match the previously reviewed immutable package")
    base = f"https://github.com/letsgomaslow/maslow-releases/releases/download/sha256-{VOICE_SOURCE_SHA256}/maslow-hub-0.3.2-1-any.pkg.tar.zst"
    if record["packageUrl"] != base or record["signatureUrl"] != base + ".signature":
        raise BuildError("Voice donor URL is not the expected immutable public release")
    # Expiry controls update eligibility. This operation only recovers a pinned,
    # previously signed immutable payload; it does not install/promote metadata.
    return record


def download(url, output, limit):
    if urlsplit(url).scheme != "https":
        raise BuildError("downloads require HTTPS")
    run(["curl", "-q", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "15",
         "--max-time", "900", "--max-filesize", str(limit), "--output", str(output), url], timeout=910)


def export_checkout(checkout, sha, output, *subpaths):
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise BuildError("source and recipe revisions must be full lowercase commit SHAs")
    head = run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = run(["git", "-C", str(checkout), "status", "--porcelain", "--untracked-files=all"], capture_output=True, text=True).stdout
    if head != sha or dirty:
        raise BuildError("checkout must be clean and at the exact requested revision")
    output.mkdir()
    with tempfile.TemporaryFile() as archive:
        command = ["git", "-C", str(checkout), "archive", sha, *subpaths]
        run(command, stdout=archive)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as source:
            # Python 3.12+ data filtering prevents absolute/traversal paths and
            # escaping links. Git metadata and credential helpers are absent.
            source.extractall(output, filter="data")


def payload_files(package, prefix, label, require_manifest=True):
    """Read only regular members under prefix; never extract arbitrary package paths.

    With require_manifest=False an absent bundle is an empty result, so a caller can
    require that a package carries no file at all under prefix.
    """
    files = {}
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(["zstd", "-dc", str(package)], stdout=subprocess.PIPE, stderr=errors)
        try:
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                total = 0
                for member in archive:
                    raw = member.name
                    if raw.startswith("./"):
                        raw = raw[2:]
                    path = PurePosixPath(raw)
                    if path.is_absolute() or ".." in path.parts:
                        raise BuildError("unsafe path in package")
                    if raw == prefix.rstrip("/") and not member.isdir():
                        raise BuildError(f"{label} payload path must be a directory")
                    if not raw.startswith(prefix):
                        continue
                    relative = raw[len(prefix):]
                    if member.isdir():
                        continue
                    if not member.isfile() or not relative or relative in files:
                        raise BuildError(f"{label} payload must contain unique regular files")
                    if relative != "manifest.json" and not re.fullmatch(r"packages/[a-z0-9._-]+\.pkg\.tar\.zst", relative):
                        raise BuildError(f"unexpected {label} payload file")
                    total += member.size
                    if member.size > MAX_PACKAGE or total > 2 * MAX_PACKAGE:
                        raise BuildError(f"{label} payload exceeds its size bound")
                    stream = archive.extractfile(member)
                    files[relative] = stream.read()
            if process.wait(timeout=30):
                raise BuildError("cannot decompress package")
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait()
    if require_manifest and "manifest.json" not in files:
        raise BuildError(f"package is missing the {label} bundle")
    return files


def check_bundle(files, names, label):
    """The bundle manifest names exactly these packages and every byte matches it."""
    value = json.loads(files["manifest.json"])
    records = value.get("packages", [])
    if value.get("schemaVersion") != 1 or len(records) != len(names) or {item["name"] for item in records} != names:
        raise BuildError(f"{label} manifest must preserve all reviewed packages")
    expected = {"manifest.json"}
    for record in records:
        filename = "packages/" + record["filename"]
        payload = files.get(filename, b"")
        if not payload or len(payload) != record["size"] or hashlib.sha256(payload).hexdigest() != record["sha256"]:
            raise BuildError(f"{label} package bytes do not match its bundle manifest")
        expected.add(filename)
    if set(files) != expected:
        raise BuildError(f"unexpected {label} bundle members")
    return files


def voice_files(package):
    return check_bundle(payload_files(package, VOICE_PREFIX, "Voice"), {"maslow-voice", "hermes-agent", "maslow-voice-local"}, "Voice")


def hands_files(package):
    return check_bundle(payload_files(package, HANDS_PREFIX, "Hands"), {"maslow-hands"}, "Hands")


def recipe_field(text, name, pattern):
    """One plain top-level assignment from a PKGBUILD, read as text and never sourced."""
    values = re.findall(rf"^{name}=({pattern})$", text, flags=re.MULTILINE)
    if len(values) != 1:
        raise BuildError(f"recipe must set {name} exactly once")
    return values[0]


def recipe_release(pkgbuild, version):
    """The pkgver-pkgrel the recipe builds for this source version.

    pkgver() replaces pkgver from the source, and makepkg then resets pkgrel to
    1; a stale recipe pkgver would silently publish a different release.
    """
    text = Path(pkgbuild).read_text()
    pkgver = recipe_field(text, "pkgver", r"[0-9]+\.[0-9]+\.[0-9]+")
    pkgrel = recipe_field(text, "pkgrel", r"[1-9][0-9]*")
    if pkgver != version:
        raise BuildError(f"recipe pkgver {pkgver} must equal the source version {version}")
    return f"{pkgver}-{pkgrel}"


def hands_pin(pkgbuild):
    text = Path(pkgbuild).read_text()
    return recipe_field(text, "_hands_commit", "[0-9a-f]{40}"), recipe_field(text, "_hands_archive_sha256", "[0-9a-f]{64}")


def hands_archive(checkout, commit, expected, output):
    """The exact reviewed maslow-os archive the recipe pins, made from the commit object.

    The checkout's working tree is not read, so it need not be clean or at the commit.
    """
    found = subprocess.run(["git", "-C", str(checkout), "cat-file", "-t", f"{commit}^{{commit}}"], capture_output=True, text=True, timeout=120)
    if found.stdout.strip() != "commit":
        raise BuildError(f"Hands checkout does not have the pinned commit {commit[:12]}; fetch it first")
    run(["git", "-C", str(checkout), "archive", "--format=tar", "--prefix=maslow-os/", "-o", str(output), commit], timeout=600)
    if digest(output) != expected:
        raise BuildError("Hands archive does not reproduce the recipe's pinned SHA-256")


def package_identity(package):
    metadata = run(["bsdtar", "-xOf", str(package), ".PKGINFO"], text=True).stdout
    fields = {}
    for line in metadata.splitlines():
        if " = " in line:
            key, value = line.split(" = ", 1)
            fields.setdefault(key, []).append(value)
    return fields


def single_build(recipe, name, release):
    packages = list(Path(recipe).glob("*.pkg.tar.zst"))
    if len(packages) != 1 or packages[0].name != f"{name}-{release}-any.pkg.tar.zst":
        raise BuildError(f"{name} recipe produced an unexpected package set")
    return packages[0]


def inside_container_checks(inputs=Path("/inputs"), runtime_root=Path("/run/user"), home=None):
    """Run the Hub's own tests the way release/check.sh runs them on Maslow OS
    (and .circleci/arch-check.sh in this image): an ordinary user with a 0700
    /run/user/<uid> runtime directory, its own HOME and umask 022. The Hub
    refuses uid 0 by design, so a root run cannot pass. The process sees only a
    read-only export and its own copy, with no network, credentials, Docker
    socket or candidate output mount. Test output goes to the container's
    stdout, which the host keeps in the run folder or captures."""
    uid = os.getuid()
    if uid == 0 or os.geteuid() == 0:
        raise BuildError("the Hub tests must run as an ordinary user, not root")
    user = pwd.getpwuid(uid)
    runtime = runtime_root / str(uid)
    info = runtime.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise BuildError(f"{runtime} must be a 0700 directory owned by the test user")
    home = Path(home or user.pw_dir)
    private = home / "hub-tests"
    private.mkdir(mode=0o700)
    source = private / "source"
    shutil.copytree(inputs / "source", source)
    env = {key: value for key, value in os.environ.items() if key not in {"TMPDIR", "MASLOW_HANDS_ENGINE_SRC"}}
    env.update(HOME=str(home), USER=user.pw_name, LOGNAME=user.pw_name, XDG_RUNTIME_DIR=str(runtime))
    # The Hub's Hands contract tests compare it with the engine it carries; given
    # the pinned engine source they run instead of skipping.
    if (inputs / "hands-source.tar").is_file():
        env["MASLOW_HANDS_ENGINE_SRC"] = str(hands_engine(inputs / "hands-source.tar", private / "hands-engine"))
    os.umask(0o022)
    for argv, timeout in ((["python", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"], 900),
                          (["node", "tests/ui-contract-test.mjs"], 300)):
        sys.stdout.flush()
        subprocess.run(argv, cwd=source, env=env, check=True, timeout=timeout, stderr=subprocess.STDOUT)


def archive_preflight(source, package, release):
    fields = package_identity(package)
    if fields.get("pkgname") != ["maslow-hub"] or fields.get("pkgver") != [release] or fields.get("arch") != ["any"]:
        raise BuildError("built archive package identity does not match the candidate")
    if fields.get("conflict") or fields.get("replaces"):
        raise BuildError("Hub package may not conflict with or replace unrelated packages")
    # Execute the actual candidate helper's archive policy, without installing
    # the package or pretending the build container has target runtime deps.
    # A fresh subprocess imports helper.common relative to the exported source.
    code = """from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from helper.updater import Updater
root = Path('/tmp/archive-preflight')
updater = Updater(root / 'state', root / 'cache', root / 'channel.json', root / 'unused-public.pem')
updater._validate_archive_paths(Path(sys.argv[2]))
"""
    run(["python", "-c", code, str(source), str(package)], timeout=300)


def build_hands(work, source, inputs=Path("/inputs")):
    """Build maslow-hands from the pinned archive and lay it out as the Hub's Hands bundle."""
    original = inputs / "recipe" / HANDS_RECIPE / "PKGBUILD"
    recipe = work / "hands-recipe"
    shutil.copytree(original.parent, recipe)
    # makepkg rewrites pkgver (and resets pkgrel) in its copy; compare with the reviewed original.
    commit, archive_sha = hands_pin(original)
    # A release build never packages a development checkout (MASLOW_HANDS_SRC).
    env = {key: value for key, value in os.environ.items() if key != "MASLOW_HANDS_SRC"}
    env["MASLOW_HANDS_ARCHIVE"] = str(inputs / "hands-source.tar")
    run(["makepkg", "--nodeps", "--noconfirm"], cwd=recipe, env=env, timeout=1800)
    packages = list(recipe.glob("*.pkg.tar.zst"))
    if len(packages) != 1:
        raise BuildError("maslow-hands recipe produced an unexpected package set")
    fields = package_identity(packages[0])
    release = (fields.get("pkgver") or [""])[0]
    if fields.get("pkgname") != ["maslow-hands"] or fields.get("arch") != ["any"] or len(fields.get("pkgver", [])) != 1 or not re.fullmatch(RELEASE, release):
        raise BuildError("built maslow-hands archive identity is unexpected")
    if release != recipe_release(original, release.split("-", 1)[0]):
        raise BuildError("built maslow-hands release does not match its recipe")
    package = single_build(recipe, "maslow-hands", release)
    bundle = work / "hands"
    (bundle / "packages").mkdir(parents=True)
    shutil.copyfile(package, bundle / "packages" / package.name)
    record = {"name": "maslow-hands", "version": release, "filename": package.name, "sha256": digest(package), "size": package.stat().st_size}
    (bundle / "manifest.json").write_text(json.dumps({"schemaVersion": 1, "packages": [record]}, indent=2) + "\n")
    # The Hub's own checker also refuses any build but a reviewed pinned archive.
    run(["python", str(source / "release/check-hands-bundle.py"), str(bundle)])
    files = {"manifest.json": (bundle / "manifest.json").read_bytes(), "packages/" + package.name: package.read_bytes()}
    summary = {"version": release, "sourceRepository": HANDS_REPOSITORY, "sourceCommit": commit, "archiveSha256": archive_sha,
               "package": {key: record[key] for key in ("filename", "sha256", "size")},
               "manifestSha256": hashlib.sha256(files["manifest.json"]).hexdigest()}
    return bundle, files, summary


def inside_container(inputs=Path("/inputs"), work=Path("/tmp/build"), output=Path("/output")):
    # The container mounts; tests pass temporary directories instead.
    work.mkdir()
    source = work / "source"
    shutil.copytree(inputs / "source", source)
    recipe = work / "recipe"
    shutil.copytree(inputs / "recipe/pkgbuilds/maslow-hub", recipe)
    # Build Hands first so the Hub archive can carry it.
    hands = build_hands(work, source, inputs) if (inputs / "recipe" / HANDS_RECIPE).is_dir() else None
    bundle = work / "voice"
    original_voice = voice_files(inputs / "donor.pkg.tar.zst")
    for name, payload in original_voice.items():
        target = bundle / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    run(["python", str(source / "release/check-voice-bundle.py"), str(bundle)])
    version = json.loads((source / "release/version.json").read_text())["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or json.loads((source / "ui/manifest.json").read_text())["version"] != version:
        raise BuildError("source and UI versions must match")
    release = recipe_release(recipe / "PKGBUILD", version)
    env = dict(os.environ, MASLOW_HUB_SRC=str(source), MASLOW_VOICE_BUNDLE=str(bundle))
    env.pop("MASLOW_HANDS_BUNDLE", None)
    if hands:
        env["MASLOW_HANDS_BUNDLE"] = str(hands[0])
    run(["makepkg", "--nodeps", "--noconfirm"], cwd=recipe, env=env, timeout=1800)
    package = single_build(recipe, "maslow-hub", release)
    archive_preflight(source, package, release)
    if voice_files(package) != original_voice:
        raise BuildError("built package did not preserve the exact Voice payload")
    checks = ["Hub Python tests", "Hub UI contract tests", "unchanged recipe build", "updater archive ownership policy", "package identity and conflict checks", "exact Voice payload comparison"]
    if hands:
        if hands_files(package) != hands[1]:
            raise BuildError("built package did not carry the exact Hands payload")
        checks += ["maslow-hands pinned-archive build and checks", "Hub Hands bundle check", "exact Hands payload comparison"]
    elif payload_files(package, HANDS_PREFIX, "Hands", require_manifest=False):
        # Any file under the Hands directory, with or without a manifest, is a payload.
        raise BuildError("recipe without maslow-hands produced a Hands payload")
    shutil.copyfile(package, output / package.name)
    result = {"version": version, "release": release, "voiceManifestSha256": hashlib.sha256(original_voice["manifest.json"]).hexdigest(),
              "hands": hands[2] if hands else None, "checks": checks}
    (output / "build-result.json").write_text(json.dumps(result))


def build(args):
    if not re.fullmatch(r"archlinux@sha256:[0-9a-f]{64}", args.arch_image):
        raise BuildError("Arch build image must use an explicit sha256 digest")
    notes = json.loads(args.notes_file.read_text())
    if not isinstance(notes, list) or not notes or any(not isinstance(note, str) or not note.strip() for note in notes):
        raise BuildError("release notes must be a nonempty JSON array of strings")
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise BuildError("candidate output directory must be empty")
    record = donor_record(args.channel_dir, args.public_key)
    with tempfile.TemporaryDirectory(prefix="hub-candidate-") as temporary:
        root = Path(temporary)
        inputs = root / "inputs"
        inputs.mkdir()
        export_checkout(args.source_dir, args.source_sha, inputs / "source")
        # The recipe commit decides whether this Hub carries Hands: the 2.0.3
        # rollback seed's recipe has no maslow-hands, a 2.x Hands recipe does.
        with_hands = subprocess.run(["git", "-C", str(args.recipe_dir), "cat-file", "-e", f"{args.recipe_sha}:{HANDS_RECIPE}/PKGBUILD"],
                                    capture_output=True, timeout=120).returncode == 0
        export_checkout(args.recipe_dir, args.recipe_sha, inputs / "recipe", "pkgbuilds/maslow-hub", *([HANDS_RECIPE] if with_hands else []))
        if with_hands:
            if not getattr(args, "hands_dir", None):
                raise BuildError("this recipe builds maslow-hands; pass the maslow-os checkout as --hands-dir")
            if not (inputs / "source/release/check-hands-bundle.py").is_file():
                raise BuildError("Hub source has no release/check-hands-bundle.py, so it cannot carry Hands")
            commit, archive_sha = hands_pin(inputs / "recipe" / HANDS_RECIPE / "PKGBUILD")
            hands_archive(args.hands_dir, commit, archive_sha, inputs / "hands-source.tar")
        donor = inputs / "donor.pkg.tar.zst"
        download(record["packageUrl"], donor, MAX_PACKAGE)
        signature = root / "donor.signature"
        download(record["signatureUrl"], signature, 16384)
        if donor.stat().st_size != record["packageSize"] or digest(donor) != VOICE_SOURCE_SHA256:
            raise BuildError("downloaded Voice donor size or checksum mismatch")
        verify_signature(args.public_key, donor, signature)
        # The public-only Docker build context contains neither source nor key.
        context = root / "docker"
        context.mkdir()
        # The uid check is its own layer so the cached package layer stays valid.
        (context / "Dockerfile").write_text(f"FROM {args.arch_image}\nRUN pacman -Syu --noconfirm base-devel python nodejs git openssl zstd && useradd -m builder\n"
                                            f"RUN test \"$(id -u builder):$(id -g builder)\" = {BUILDER_UID}:{BUILDER_UID}\nUSER builder\n")
        image_file = root / "image-id"
        run(["docker", "build", "--platform", "linux/amd64", "--iidfile", str(image_file), str(context)], timeout=1800)
        log_dir = getattr(args, "log_dir", None)
        image = image_file.read_text().strip()
        run_logged(checks_container(image, inputs / "source", Path(__file__).resolve(), hands=with_hands and inputs / "hands-source.tar"),
                   log_dir and log_dir / "container-checks.log", "Hub tests in the container", 1500)
        staged = root / "output"
        staged.mkdir(mode=0o777)
        staged.chmod(0o777)
        run_logged(["docker", "run", "--rm", "--platform", "linux/amd64", "--network", "none", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--mount", f"type=bind,src={inputs},dst=/inputs,readonly",
                    "--mount", f"type=bind,src={Path(__file__).resolve()},dst=/build-candidate.py,readonly",
                    "--mount", f"type=bind,src={staged},dst=/output", image,
                    "python", "/build-candidate.py", "--inside-container"],
                   log_dir and log_dir / "container-build.log", "Candidate build in the container", 2400)
        result = json.loads((staged / "build-result.json").read_text())
        release = result["release"]
        if not re.fullmatch(RELEASE, release) or release.split("-", 1)[0] != result["version"]:
            raise BuildError("container reported an invalid package release")
        if bool(result.get("hands")) != with_hands:
            raise BuildError("container Hands result does not match the recipe")
        filename = f"maslow-hub-{release}-any.pkg.tar.zst"
        package = staged / filename
        review = {"schemaVersion": 2, "version": result["version"], "release": release,
                  "package": {"filename": filename, "sha256": digest(package), "size": package.stat().st_size},
                  "source": {"repository": "letsgomaslow/maslow-hub", "commit": args.source_sha},
                  "recipe": {"repository": "letsgomaslow/maslow-os-pkgs", "commit": args.recipe_sha},
                  "voice": {"sourceVersion": "0.3.2", "sourceSha256": VOICE_SOURCE_SHA256, "manifestSha256": result["voiceManifestSha256"]},
                  "hands": result.get("hands"), "buildImage": args.arch_image, "notes": notes}
        args.output_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(package, args.output_dir / filename)
        (args.output_dir / "review.json").write_text(json.dumps(review, indent=2) + "\n")
        print(json.dumps(review, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--inside-container", action="store_true", help=argparse.SUPPRESS)
    modes.add_argument("--inside-container-checks", action="store_true", help=argparse.SUPPRESS)
    for name in ("source-dir", "recipe-dir", "channel-dir", "public-key", "notes-file", "output-dir"):
        parser.add_argument(f"--{name}", type=Path)
    parser.add_argument("--hands-dir", type=Path, help="maslow-os checkout holding the commit the maslow-hands recipe pins")
    parser.add_argument("--log-dir", type=Path, help="private folder for the container steps' output (local runs; never a public log)")
    for name in ("source-sha", "recipe-sha", "arch-image"):
        parser.add_argument(f"--{name}")
    args = parser.parse_args()
    try:
        if args.inside_container_checks:
            inside_container_checks()
        elif args.inside_container:
            inside_container()
        elif any(value is None for name, value in vars(args).items() if name not in {"inside_container", "inside_container_checks", "hands_dir", "log_dir"}):
            parser.error("all build inputs are required")
        else:
            build(args)
    except (BuildError, subprocess.SubprocessError, OSError, ValueError, KeyError) as error:
        # Inside a container, a failed step's captured output goes to the
        # container's stdout, which the host keeps private (run folder or captured).
        if (args.inside_container or args.inside_container_checks) and isinstance(error, subprocess.CalledProcessError):
            for stream in (error.stdout, error.stderr):
                if stream:
                    sys.stderr.write(stream.decode(errors="replace") if isinstance(stream, bytes) else stream)
        parser.exit(1, f"Candidate build failed: {error}\n")


if __name__ == "__main__":
    main()
