"""Candidate preparation tests use synthetic keys/archives, never production secrets."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "build-candidate.py"
SPEC = importlib.util.spec_from_file_location("build_candidate", SCRIPT)
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def bundle(self):
        files, records = {}, []
        for name in ("maslow-voice", "maslow-voice-local", "hermes-agent"):
            filename = f"{name}-0.1.4-9-x86_64.pkg.tar.zst"
            payload = f"synthetic {name}".encode()
            files["packages/" + filename] = payload
            records.append({"name": name, "version": "0.1.4-9", "filename": filename,
                            "sha256": hashlib.sha256(payload).hexdigest(), "size": len(payload)})
        files["manifest.json"] = json.dumps({"schemaVersion": 1, "packages": records}).encode()
        return files

    def archive(self, entries):
        path = self.root / "fixture.tar"
        with tarfile.open(path, "w") as archive:
            for name, payload in entries:
                info = tarfile.TarInfo(name)
                if payload is None:
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/tmp/escape"
                    archive.addfile(info)
                else:
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
        return path

    def read_voice(self, entries):
        path = self.archive(entries)
        popen = subprocess.Popen
        # Tests use plain synthetic tar streams; production invokes zstd.
        with mock.patch.object(builder.subprocess, "Popen", side_effect=lambda argv, **kw: popen(["cat", str(path)], **kw)):
            return builder.voice_files(path)

    def test_recovers_exact_reviewed_voice_files_only(self):
        files = self.bundle()
        entries = [(builder.VOICE_PREFIX + name, data) for name, data in files.items()]
        entries.append(("usr/lib/maslow-hub/helper/private-source.py", b"not extracted"))
        self.assertEqual(self.read_voice(entries), files)

    def test_symlinks_duplicate_paths_and_traversal_fail(self):
        cases = [[(builder.VOICE_PREFIX + "manifest.json", None)],
                 [(builder.VOICE_PREFIX + "manifest.json", b"{}"), (builder.VOICE_PREFIX + "manifest.json", b"{}")],
                 [("../../outside", b"bad")], [("/absolute", b"bad")]]
        for entries in cases:
            with self.subTest(entries=entries), self.assertRaises(builder.BuildError):
                self.read_voice(entries)

    def test_missing_or_altered_voice_is_rejected(self):
        with self.assertRaisesRegex(builder.BuildError, "missing"):
            self.read_voice([("usr/bin/unrelated", b"data")])
        files = self.bundle()
        files[next(name for name in files if name.startswith("packages/"))] += b"tampered"
        with self.assertRaisesRegex(builder.BuildError, "do not match"):
            self.read_voice([(builder.VOICE_PREFIX + name, data) for name, data in files.items()])

    def test_unexpected_voice_file_is_rejected(self):
        files = self.bundle()
        files["private.pem"] = b"not allowed"
        with self.assertRaisesRegex(builder.BuildError, "unexpected"):
            self.read_voice([(builder.VOICE_PREFIX + name, data) for name, data in files.items()])

    def test_pinned_public_key_and_signature_are_both_checked(self):
        private, public = self.root / "private.pem", self.root / "public.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)], check=True, capture_output=True)
        raw = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(public), "-outform", "DER"], check=True, capture_output=True).stdout
        payload, signature = self.root / "payload", self.root / "signature"
        payload.write_bytes(b"synthetic test data")
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(private), "-out", str(signature), str(payload)], check=True, capture_output=True)
        with self.assertRaisesRegex(builder.BuildError, "fingerprint"):
            builder.verify_signature(public, payload, signature)
        with mock.patch.object(builder, "TRUST_SHA256", hashlib.sha256(raw).hexdigest()):
            builder.verify_signature(public, payload, signature)
            payload.write_bytes(b"changed")
            with self.assertRaises(subprocess.CalledProcessError):
                builder.verify_signature(public, payload, signature)

    def donor(self):
        base = f"https://github.com/letsgomaslow/maslow-releases/releases/download/sha256-{builder.VOICE_SOURCE_SHA256}/maslow-hub-0.3.2-1-any.pkg.tar.zst"
        return {"version": "0.3.2", "sha256": builder.VOICE_SOURCE_SHA256, "packageSize": 1234,
                "packageUrl": base, "signatureUrl": base + ".signature"}

    def write_manifest(self, record):
        (self.root / "manifest.json").write_text(json.dumps({"channel": "staging", "releases": [record]}))

    def test_only_exact_authenticated_voice_donor_is_accepted(self):
        original = self.donor()
        self.write_manifest(original)
        with mock.patch.object(builder, "verify_signature") as verify:
            self.assertEqual(builder.donor_record(self.root, self.root / "public.pem"), original)
            verify.assert_called_once()
            for field, value in (("sha256", "0" * 64), ("packageUrl", "https://evil.test/package"), ("signatureUrl", "https://evil.test/sig"), ("packageSize", -1)):
                modified = dict(original, **{field: value})
                self.write_manifest(modified)
                with self.subTest(field=field), self.assertRaises(builder.BuildError):
                    builder.donor_record(self.root, self.root / "public.pem")

    def test_non_exact_or_dirty_checkouts_fail_before_export(self):
        with self.assertRaisesRegex(builder.BuildError, "full lowercase"):
            builder.export_checkout(self.root, "main", self.root / "export")
        for head, dirty in (("b" * 40, ""), ("a" * 40, " M file")):
            responses = [subprocess.CompletedProcess([], 0, stdout=head), subprocess.CompletedProcess([], 0, stdout=dirty)]
            with mock.patch.object(builder, "run", side_effect=responses):
                with self.assertRaisesRegex(builder.BuildError, "clean"):
                    builder.export_checkout(self.root, "a" * 40, self.root / "export")

    def test_private_command_output_is_captured(self):
        with mock.patch.object(builder.subprocess, "run") as execute:
            builder.run(["python", "private-test.py"])
        self.assertTrue(execute.call_args.kwargs["capture_output"])
        self.assertTrue(execute.call_args.kwargs["check"])

    def test_archive_preflight_uses_actual_helper_policy_without_installing(self):
        metadata = "pkgname = maslow-hub\npkgver = 0.3.3-1\narch = any\ndepend = quickshell\n"
        with mock.patch.object(builder, "run", return_value=subprocess.CompletedProcess([], 0, stdout=metadata)) as execute:
            builder.archive_preflight(self.root / "source", self.root / "package", "0.3.3-1")
        self.assertEqual(execute.call_args_list[0].args[0][:2], ["bsdtar", "-xOf"])
        command = execute.call_args_list[1].args[0]
        self.assertEqual(command[:2], ["python", "-c"])
        self.assertIn("from helper.updater import Updater", command[2])
        self.assertIn("updater._validate_archive_paths", command[2])
        self.assertEqual(command[-2:], [str(self.root / "source"), str(self.root / "package")])
        self.assertNotIn("pacman", " ".join(command))

    def test_archive_preflight_rejects_identity_conflicts_and_policy_failure(self):
        valid = "pkgname = maslow-hub\npkgver = 0.3.3-1\narch = any\n"
        invalid = [valid + "conflict = other\n", valid + "replaces = other\n",
                   valid.replace("0.3.3-1", "0.3.2-1"), valid + "pkgname = duplicate\n"]
        for metadata in invalid:
            with mock.patch.object(builder, "run", return_value=subprocess.CompletedProcess([], 0, stdout=metadata)) as execute:
                with self.subTest(metadata=metadata), self.assertRaises(builder.BuildError):
                    builder.archive_preflight(self.root / "source", self.root / "package", "0.3.3-1")
                self.assertEqual(execute.call_count, 1)
        with mock.patch.object(builder, "run", side_effect=[subprocess.CompletedProcess([], 0, stdout=valid), subprocess.CalledProcessError(1, "helper archive policy")]):
            with self.assertRaises(subprocess.CalledProcessError):
                builder.archive_preflight(self.root / "source", self.root / "package", "0.3.3-1")

    def test_archive_preflight_takes_the_release_from_the_recipe_not_an_assumed_one(self):
        metadata = "pkgname = maslow-hub\npkgver = 2.1.0-5\narch = any\n"
        with mock.patch.object(builder, "run", return_value=subprocess.CompletedProcess([], 0, stdout=metadata)):
            builder.archive_preflight(self.root / "source", self.root / "package", "2.1.0-5")
            with self.assertRaises(builder.BuildError):
                builder.archive_preflight(self.root / "source", self.root / "package", "2.1.0-1")

    def test_recipe_release_reads_pkgver_and_pkgrel_without_sourcing(self):
        pkgbuild = self.root / "PKGBUILD"
        pkgbuild.write_text("pkgname=maslow-hub\n# pkgrel=9 in a comment\npkgver=2.0.3\npkgrel=2\n")
        self.assertEqual(builder.recipe_release(pkgbuild, "2.0.3"), "2.0.3-2")
        # pkgver() would replace a stale pkgver and makepkg would reset pkgrel to 1.
        with self.assertRaisesRegex(builder.BuildError, "must equal"):
            builder.recipe_release(pkgbuild, "2.1.0")
        for text in ("pkgver=2.0.3\n", "pkgver=2.0.3\npkgrel=2\npkgrel=3\n", "pkgver=2.0.3\npkgrel=0\n", "pkgver=2.0.3\npkgrel=$(id)\n"):
            pkgbuild.write_text(text)
            with self.subTest(text=text), self.assertRaises(builder.BuildError):
                builder.recipe_release(pkgbuild, "2.0.3")

    def test_hands_pin_and_archive_must_reproduce(self):
        pkgbuild = self.root / "PKGBUILD"
        pkgbuild.write_text(f"_hands_commit={'a' * 40}\n_hands_archive_sha256={'b' * 64}\n")
        self.assertEqual(builder.hands_pin(pkgbuild), ("a" * 40, "b" * 64))
        pkgbuild.write_text(f"_hands_commit=main\n_hands_archive_sha256={'b' * 64}\n")
        with self.assertRaises(builder.BuildError):
            builder.hands_pin(pkgbuild)
        checkout = self.root / "maslow-os"
        checkout.mkdir()
        for argv in (["init", "-q"], ["config", "user.email", "t@example.test"], ["config", "user.name", "t"]):
            subprocess.run(["git", "-C", str(checkout), *argv], check=True, capture_output=True)
        (checkout / "LICENSE").write_text("fixture\n")
        subprocess.run(["git", "-C", str(checkout), "add", "LICENSE"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(checkout), "commit", "-qm", "fixture"], check=True, capture_output=True)
        commit = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        expected = subprocess.run(["git", "-C", str(checkout), "archive", "--format=tar", "--prefix=maslow-os/", commit], check=True, capture_output=True).stdout
        output = self.root / "hands.tar"
        builder.hands_archive(checkout, commit, hashlib.sha256(expected).hexdigest(), output)
        self.assertEqual(output.read_bytes(), expected)
        with self.assertRaisesRegex(builder.BuildError, "pinned SHA-256"):
            builder.hands_archive(checkout, commit, "0" * 64, self.root / "other.tar")
        with self.assertRaisesRegex(builder.BuildError, "fetch it first"):
            builder.hands_archive(checkout, "c" * 40, "0" * 64, self.root / "missing.tar")

    def read_hands(self, entries):
        path = self.archive(entries)
        popen = subprocess.Popen
        with mock.patch.object(builder.subprocess, "Popen", side_effect=lambda argv, **kw: popen(["cat", str(path)], **kw)):
            return builder.hands_files(path)

    def test_hands_payload_must_match_its_manifest(self):
        payload = b"synthetic maslow-hands"
        filename = "maslow-hands-0.1.0-5-any.pkg.tar.zst"
        record = {"name": "maslow-hands", "version": "0.1.0-5", "filename": filename,
                  "sha256": hashlib.sha256(payload).hexdigest(), "size": len(payload)}
        files = {"manifest.json": json.dumps({"schemaVersion": 1, "packages": [record]}).encode(), "packages/" + filename: payload}
        entries = [(builder.HANDS_PREFIX + name, data) for name, data in files.items()]
        self.assertEqual(self.read_hands(entries + [(builder.VOICE_PREFIX + "manifest.json", b"{}")]), files)
        with self.assertRaisesRegex(builder.BuildError, "missing the Hands"):
            self.read_hands([(builder.VOICE_PREFIX + "manifest.json", b"{}")])
        with self.assertRaisesRegex(builder.BuildError, "do not match"):
            self.read_hands([(builder.HANDS_PREFIX + "manifest.json", files["manifest.json"]), (builder.HANDS_PREFIX + "packages/" + filename, payload + b"x")])

    def read_payload(self, entries, prefix, **options):
        path = self.archive(entries)
        popen = subprocess.Popen
        with mock.patch.object(builder.subprocess, "Popen", side_effect=lambda argv, **kw: popen(["cat", str(path)], **kw)):
            return builder.payload_files(path, prefix, "Hands", **options)

    def test_absent_payload_check_sees_any_file_not_just_a_manifest(self):
        # No manifest, but a package file under the Hands directory: still a Hands payload.
        stray = [(builder.HANDS_PREFIX + "packages/x.pkg.tar.zst", b"x")]
        self.assertEqual({"packages/x.pkg.tar.zst": b"x"}, self.read_payload(stray, builder.HANDS_PREFIX, require_manifest=False))
        self.assertEqual({}, self.read_payload([("usr/bin/unrelated", b"data")], builder.HANDS_PREFIX, require_manifest=False))
        with self.assertRaisesRegex(builder.BuildError, "missing"):
            self.read_payload(stray, builder.HANDS_PREFIX)
        with self.assertRaisesRegex(builder.BuildError, "directory"):
            self.read_payload([(builder.HANDS_PREFIX.rstrip("/"), b"not a directory")], builder.HANDS_PREFIX, require_manifest=False)

    # ---- the in-container build (build_hands, inside_container) with a fake makepkg ----
    HANDS_PKGBUILD = f"pkgname=maslow-hands\npkgver=0.1.0\npkgrel=5\n_hands_commit={'9' * 40}\n_hands_archive_sha256={'8' * 64}\n"

    def tar(self, path, entries):
        with tarfile.open(path, "w") as archive:
            for name, payload in entries:
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
        return path

    def container_inputs(self, hands=True):
        inputs = self.root / "inputs"
        (inputs / "source/release").mkdir(parents=True)
        (inputs / "source/ui").mkdir()
        (inputs / "source/release/version.json").write_text('{"version": "2.1.0"}')
        (inputs / "source/ui/manifest.json").write_text('{"version": "2.1.0"}')
        (inputs / "recipe/pkgbuilds/maslow-hub").mkdir(parents=True)
        (inputs / "recipe/pkgbuilds/maslow-hub/PKGBUILD").write_text("pkgname=maslow-hub\npkgver=2.1.0\npkgrel=5\n")
        if hands:
            (inputs / "recipe" / builder.HANDS_RECIPE).mkdir(parents=True)
            (inputs / "recipe" / builder.HANDS_RECIPE / "PKGBUILD").write_text(self.HANDS_PKGBUILD)
            (inputs / "hands-source.tar").write_bytes(b"pinned archive")
        self.voice = self.bundle()
        self.tar(inputs / "donor.pkg.tar.zst", [(".PKGINFO", b"pkgname = maslow-hub\npkgver = 0.3.2-1\narch = any\n")]
                 + [(builder.VOICE_PREFIX + name, data) for name, data in self.voice.items()])
        return inputs

    def run_container(self, hands=True, hands_built=(("maslow-hands", "0.1.0-5"),), hub_release="2.1.0-5",
                      hub_hands="built", environ=None):
        """Run inside_container with makepkg faked: it drops synthetic packages like the real recipes.

        hands_built: (pkgname, release[, filename]) of each package the maslow-hands recipe leaves.
        hub_hands: "built" (the Hub carries MASLOW_HANDS_BUNDLE), or a dict of files to carry instead.
        """
        inputs, work, output = self.container_inputs(hands), self.root / "work", self.root / "output"
        output.mkdir()
        calls = []
        real_run, popen = subprocess.run, subprocess.Popen

        def execute(argv, **kwargs):
            calls.append((argv, kwargs))
            if argv[0] == "makepkg":
                cwd, env = Path(kwargs["cwd"]), kwargs["env"]
                if cwd.name == "hands-recipe":
                    for name, release, *filename in hands_built:
                        self.tar(cwd / (filename[0] if filename else f"{name}-{release}-any.pkg.tar.zst"),
                                 [(".PKGINFO", f"pkgname = {name}\npkgver = {release}\narch = any\n".encode()),
                                  ("usr/lib/maslow-hands/package.json", release.encode())])
                    return subprocess.CompletedProcess(argv, 0)
                entries = [(".PKGINFO", f"pkgname = maslow-hub\npkgver = {hub_release}\narch = any\n".encode())]
                voice = Path(env["MASLOW_VOICE_BUNDLE"])
                entries += [(builder.VOICE_PREFIX + str(path.relative_to(voice)), path.read_bytes()) for path in sorted(voice.rglob("*")) if path.is_file()]
                if hub_hands == "built" and "MASLOW_HANDS_BUNDLE" in env:
                    bundle = Path(env["MASLOW_HANDS_BUNDLE"])
                    entries += [(builder.HANDS_PREFIX + str(path.relative_to(bundle)), path.read_bytes()) for path in sorted(bundle.rglob("*")) if path.is_file()]
                elif isinstance(hub_hands, dict):
                    entries += [(builder.HANDS_PREFIX + name, data) for name, data in hub_hands.items()]
                self.tar(cwd / f"maslow-hub-{hub_release}-any.pkg.tar.zst", entries)
                return subprocess.CompletedProcess(argv, 0)
            if argv[0] == "bsdtar":
                return real_run(argv, check=True, capture_output=True, text=kwargs.get("text", False))
            self.assertEqual("python", argv[0])  # the Hub's check scripts and archive preflight
            return subprocess.CompletedProcess(argv, 0)

        with mock.patch.object(builder, "run", side_effect=execute), \
                mock.patch.object(builder.subprocess, "Popen", side_effect=lambda argv, **kw: popen(["cat", argv[-1]] if argv[0] == "zstd" else argv, **kw)), \
                mock.patch.dict(os.environ, environ or {}):
            builder.inside_container(inputs, work, output)
        return json.loads((output / "build-result.json").read_text()), output, calls

    def test_container_builds_hands_from_the_pinned_archive_and_the_hub_carries_it(self):
        result, output, calls = self.run_container(environ={"MASLOW_HANDS_SRC": "/home/dev/maslow-os"})
        self.assertEqual({"maslow-hub-2.1.0-5-any.pkg.tar.zst", "build-result.json"}, {path.name for path in output.iterdir()})
        self.assertEqual(("2.1.0", "2.1.0-5"), (result["version"], result["release"]))
        hands = result["hands"]
        self.assertEqual(("0.1.0-5", "9" * 40, "8" * 64), (hands["version"], hands["sourceCommit"], hands["archiveSha256"]))
        self.assertEqual("maslow-hands-0.1.0-5-any.pkg.tar.zst", hands["package"]["filename"])
        self.assertIn("exact Hands payload comparison", result["checks"])
        makepkg = [kwargs for argv, kwargs in calls if argv[0] == "makepkg"]
        self.assertEqual(["hands-recipe", "recipe"], [Path(kwargs["cwd"]).name for kwargs in makepkg])
        # The release build never packages a development checkout.
        self.assertNotIn("MASLOW_HANDS_SRC", makepkg[0]["env"])
        self.assertEqual(str(self.root / "inputs/hands-source.tar"), makepkg[0]["env"]["MASLOW_HANDS_ARCHIVE"])
        self.assertEqual(str(self.root / "work/hands"), makepkg[1]["env"]["MASLOW_HANDS_BUNDLE"])
        checks = [argv[1] for argv, _ in calls if argv[0] == "python" and argv[1] != "-c"]
        self.assertEqual([str(self.root / "work/source/release/check-hands-bundle.py"), str(self.root / "work/source/release/check-voice-bundle.py")], checks)

    def test_container_without_a_hands_recipe_builds_no_hands(self):
        result, output, calls = self.run_container(hands=False, hub_release="2.1.0-5",
                                                   environ={"MASLOW_HANDS_BUNDLE": "/somewhere/hands"})
        self.assertIsNone(result["hands"])
        self.assertNotIn("exact Hands payload comparison", result["checks"])
        makepkg = [kwargs for argv, kwargs in calls if argv[0] == "makepkg"]
        self.assertEqual(1, len(makepkg))
        self.assertNotIn("MASLOW_HANDS_BUNDLE", makepkg[0]["env"])

    def test_container_rejects_an_unexpected_maslow_hands_build(self):
        cases = {"identity is unexpected": [("maslow-handz", "0.1.0-5")],
                 # pkgver() moved on, or makepkg reset pkgrel to 1 after it.
                 "must equal": [("maslow-hands", "0.2.0-5")],
                 "does not match its recipe": [("maslow-hands", "0.1.0-1")],
                 "unexpected package set": [("maslow-hands", "0.1.0-5"), ("maslow-hands-debug", "0.1.0-5")],
                 "recipe produced an unexpected package set": [("maslow-hands", "0.1.0-5", "maslow-hands-0.1.0-5-x86_64.pkg.tar.zst")]}
        for message, built in cases.items():
            with self.subTest(message), tempfile.TemporaryDirectory() as temporary:
                self.root = Path(temporary)
                with self.assertRaisesRegex(builder.BuildError, message):
                    self.run_container(hands_built=built)
                self.assertFalse((self.root / "output/build-result.json").exists())

    def test_container_rejects_a_hub_whose_hands_payload_differs(self):
        # Self-consistent but different: a manifest and package that agree, yet are not the build.
        other = b"another maslow-hands build"
        filename = "maslow-hands-0.1.0-5-any.pkg.tar.zst"
        record = {"name": "maslow-hands", "version": "0.1.0-5", "filename": filename,
                  "sha256": hashlib.sha256(other).hexdigest(), "size": len(other)}
        swapped = {"manifest.json": json.dumps({"schemaVersion": 1, "packages": [record]}).encode(), "packages/" + filename: other}
        for label, carried, message in (("swapped", swapped, "exact Hands payload"), ("absent", {}, "missing the Hands")):
            with self.subTest(label), tempfile.TemporaryDirectory() as temporary:
                self.root = Path(temporary)
                with self.assertRaisesRegex(builder.BuildError, message):
                    self.run_container(hub_hands=carried)

    def test_container_rejects_a_hands_payload_in_a_hub_built_without_hands(self):
        files = {"manifest.json": b"{}", "packages/x.pkg.tar.zst": b"x"}
        for label, carried in (("with manifest", files), ("without manifest", {"packages/x.pkg.tar.zst": b"x"})):
            with self.subTest(label), tempfile.TemporaryDirectory() as temporary:
                self.root = Path(temporary)
                with self.assertRaisesRegex(builder.BuildError, "without maslow-hands produced a Hands payload"):
                    self.run_container(hands=False, hub_hands=carried)

    def test_container_rejects_a_hub_release_other_than_the_recipe(self):
        with self.assertRaisesRegex(builder.BuildError, "unexpected package set"):
            self.run_container(hub_release="2.1.0-1")

    def test_anonymous_download_is_bounded_https(self):
        with mock.patch.object(builder, "run") as execute:
            builder.download("https://github.com/example/package", self.root / "download", 1234)
        args = execute.call_args.args[0]
        self.assertEqual(args[:2], ["curl", "-q"])
        self.assertEqual(args[args.index("--max-filesize") + 1], "1234")
        self.assertEqual(args[args.index("--proto-redir") + 1], "=https")
        self.assertEqual(execute.call_args.kwargs["timeout"], 910)
        with self.assertRaises(builder.BuildError):
            builder.download("http://example.test/package", self.root / "download", 1234)

    def test_build_keeps_source_offline_and_exports_only_candidate_and_review(self):
        output, review, commands = self.fake_build(hands=False)
        self.assertEqual({path.name for path in output.iterdir()}, {"maslow-hub-0.3.3-2-any.pkg.tar.zst", "review.json"})
        self.assertEqual(review["schemaVersion"], 2)
        self.assertEqual(review["release"], "0.3.3-2")
        self.assertIsNone(review["hands"])
        self.assertFalse(any(argv[:3] == ["git", "-C", str(self.root / "maslow-os")] for argv in commands))
        containers = [argv for argv in commands if argv[:2] == ["docker", "run"]]
        self.assertEqual(len(containers), 2)
        self.assertIn("--inside-container-checks", containers[0])
        docker = containers[1]
        self.assertNotIn("--user", docker)  # Image USER builder applies to packaging.
        self.assertEqual(docker[docker.index("--network") + 1], "none")
        self.assertNotIn("--env", docker)
        self.assertTrue(any("dst=/inputs,readonly" in value for value in docker))

    def test_hands_recipe_builds_hands_from_the_pinned_archive_into_the_review(self):
        output, review, commands = self.fake_build(hands=True)
        self.assertEqual(review["hands"]["sourceCommit"], "9" * 40)
        self.assertEqual(review["hands"]["version"], "0.1.0-5")
        self.assertIn(["git", "-C", str(self.root / "maslow-os"), "archive"], [argv[:4] for argv in commands])
        with self.assertRaisesRegex(builder.BuildError, "--hands-dir"):
            self.fake_build(hands=True, hands_dir=None)

    def test_hub_tests_run_offline_as_the_ordinary_user_with_a_runtime_directory(self):
        output, review, commands = self.fake_build(hands=True)
        checks = next(argv for argv in commands if "--inside-container-checks" in argv)
        self.assertEqual(checks[checks.index("--user") + 1], "1000:1000")
        self.assertEqual(checks[checks.index("--tmpfs") + 1], "/run/user/1000:rw,nosuid,nodev,mode=0700,uid=1000,gid=1000")
        self.assertEqual(checks[checks.index("--network") + 1], "none")
        self.assertEqual(checks[checks.index("--cap-drop") + 1], "ALL")
        self.assertEqual(checks[checks.index("--security-opt") + 1], "no-new-privileges")
        self.assertNotIn("--env", checks)
        self.assertNotIn("--cap-add", checks)
        mounts = [checks[index + 1] for index, value in enumerate(checks) if value == "--mount"]
        self.assertEqual(len(mounts), 3)
        self.assertTrue(all(value.endswith(",readonly") for value in mounts))
        self.assertTrue(any("dst=/inputs/source," in value for value in mounts))
        self.assertTrue(any(value.endswith("/inputs/hands-source.tar,dst=/inputs/hands-source.tar,readonly") for value in mounts))
        # A Hub without Hands gets no Hands archive in its test container.
        _, _, commands = self.fake_build(hands=False)
        checks = next(argv for argv in commands if "--inside-container-checks" in argv)
        self.assertFalse(any("hands-source.tar" in value for value in checks))

    def test_container_output_is_kept_in_the_run_folder_and_named_on_failure(self):
        logs = self.root / "run"
        logs.mkdir()
        self.fake_build(hands=False, log_dir=logs)
        self.assertEqual((logs / "container-checks.log").read_text(), "checks output\n")
        self.assertEqual((logs / "container-build.log").read_text(), "build output\n")
        with self.assertRaisesRegex(builder.BuildError, "Hub tests in the container failed with exit status 1; its output is in .*container-checks.log"):
            self.fake_build(hands=False, log_dir=logs, checks_status=1)
        self.assertIn("FAILED (failures=1)", (logs / "container-checks.log").read_text())

    def test_without_a_log_folder_container_output_stays_captured(self):
        _, _, commands = self.fake_build(hands=False, record_kwargs=True)
        for argv, kwargs in commands:
            if argv[:2] == ["docker", "run"]:
                self.assertNotIn("stdout", kwargs)  # run() captures it

    def checks_tree(self):
        inputs, runtime_root, home = self.root / "inputs", self.root / "run-user", self.root / "home"
        (inputs / "source/tests").mkdir(parents=True)
        (inputs / "source/tests/test_x.py").write_text("")
        runtime_root.mkdir()
        home.mkdir(mode=0o700)
        return inputs, runtime_root, home

    @unittest.skipIf(os.getuid() == 0, "needs an ordinary user")
    def test_inside_checks_run_the_hub_tests_like_release_check_sh(self):
        inputs, runtime_root, home = self.checks_tree()
        (runtime_root / str(os.getuid())).mkdir(mode=0o700)
        calls = []
        with mock.patch.dict(os.environ, {"TMPDIR": "/tmp"}), \
                mock.patch.object(builder.subprocess, "run", side_effect=lambda argv, **kw: calls.append((argv, kw))), \
                mock.patch.object(builder.os, "umask") as umask:
            builder.inside_container_checks(inputs, runtime_root, home)
        umask.assert_called_once_with(0o022)
        self.assertEqual([argv for argv, _ in calls], [["python", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
                                                       ["node", "tests/ui-contract-test.mjs"]])
        for _, kwargs in calls:
            env = kwargs["env"]
            self.assertEqual(env["XDG_RUNTIME_DIR"], str(runtime_root / str(os.getuid())))
            self.assertEqual(env["HOME"], str(home))
            self.assertEqual(env["USER"], env["LOGNAME"])
            self.assertNotIn("TMPDIR", env)
            self.assertEqual(kwargs["cwd"], home / "hub-tests/source")
            self.assertTrue(kwargs["check"])
            self.assertNotIn("capture_output", kwargs)  # the container's stdout carries it
        self.assertTrue((home / "hub-tests/source/tests/test_x.py").is_file())
        self.assertEqual((home / "hub-tests").stat().st_mode & 0o777, 0o700)

    @unittest.skipIf(os.getuid() == 0, "needs an ordinary user")
    def test_inside_checks_give_the_hub_the_pinned_hands_engine(self):
        inputs, runtime_root, home = self.checks_tree()
        (runtime_root / str(os.getuid())).mkdir(mode=0o700)
        with tarfile.open(inputs / "hands-source.tar", "w") as archive:
            for name in ("maslow-os/LICENSE", "maslow-os/hands/package.json", "maslow-os/hands/lib/settings.mjs", "maslow-os/other/x"):
                info = tarfile.TarInfo(name)
                info.size = len(name)
                archive.addfile(info, io.BytesIO(name.encode()))
        calls = []
        with mock.patch.dict(os.environ, {"MASLOW_HANDS_ENGINE_SRC": "/somewhere/else"}), \
                mock.patch.object(builder.subprocess, "run", side_effect=lambda argv, **kw: calls.append(kw["env"])), \
                mock.patch.object(builder.os, "umask"):
            builder.inside_container_checks(inputs, runtime_root, home)
        engine = home / "hub-tests/hands-engine/maslow-os/hands"
        self.assertEqual([env["MASLOW_HANDS_ENGINE_SRC"] for env in calls], [str(engine)] * 2)
        self.assertEqual((engine / "lib/settings.mjs").read_text(), "maslow-os/hands/lib/settings.mjs")
        self.assertFalse((home / "hub-tests/hands-engine/maslow-os/other").exists())
        self.assertFalse((home / "hub-tests/hands-engine/maslow-os/LICENSE").exists())
        # Without the archive an inherited value is dropped, not passed on.
        (inputs / "hands-source.tar").unlink()
        shutil.rmtree(home / "hub-tests")
        calls.clear()
        with mock.patch.dict(os.environ, {"MASLOW_HANDS_ENGINE_SRC": "/somewhere/else"}), \
                mock.patch.object(builder.subprocess, "run", side_effect=lambda argv, **kw: calls.append(kw["env"])), \
                mock.patch.object(builder.os, "umask"):
            builder.inside_container_checks(inputs, runtime_root, home)
        self.assertTrue(calls and all("MASLOW_HANDS_ENGINE_SRC" not in env for env in calls))

    def test_hands_engine_needs_the_engine_and_refuses_unsafe_members(self):
        empty = self.archive([("maslow-os/LICENSE", b"x")])
        with self.assertRaisesRegex(builder.BuildError, "no maslow-os/hands engine"):
            builder.hands_engine(empty, self.root / "out")
        unsafe = self.archive([("maslow-os/hands/package.json", b"{}"), ("maslow-os/hands/escape", None)])
        with self.assertRaises(tarfile.TarError):
            builder.hands_engine(unsafe, self.root / "out")
        self.assertFalse((self.root / "out/maslow-os/hands/escape").is_symlink())

    def test_inside_checks_refuse_root_and_a_missing_or_open_runtime_directory(self):
        inputs, runtime_root, home = self.checks_tree()
        with mock.patch.object(builder.subprocess, "run") as execute:
            with mock.patch.object(builder.os, "getuid", return_value=0), self.assertRaisesRegex(builder.BuildError, "not root"):
                builder.inside_container_checks(inputs, runtime_root, home)
            if os.getuid() != 0:
                with self.assertRaises(FileNotFoundError):
                    builder.inside_container_checks(inputs, runtime_root, home)
                (runtime_root / str(os.getuid())).mkdir(mode=0o755)
                (runtime_root / str(os.getuid())).chmod(0o755)
                with self.assertRaisesRegex(builder.BuildError, "0700"):
                    builder.inside_container_checks(inputs, runtime_root, home)
            execute.assert_not_called()
        self.assertFalse((home / "hub-tests").exists())

    def test_build_image_pins_the_builder_uid(self):
        _, _, commands = self.fake_build(hands=False)
        dockerfile = self.dockerfile
        self.assertIn('RUN test "$(id -u builder):$(id -g builder)" = 1000:1000\n', dockerfile)
        self.assertTrue(dockerfile.endswith("USER builder\n"))

    def fake_build(self, hands, hands_dir="default", log_dir=None, checks_status=0, record_kwargs=False):
        donor_bytes, package_bytes = b"signed synthetic donor", b"synthetic built package"
        donor_sha = hashlib.sha256(donor_bytes).hexdigest()
        notes = self.root / "notes.json"
        notes.write_text('["Internal staging review candidate."]')
        output = self.root / f"candidate-{len(list(self.root.glob('candidate-*')))}"
        args = SimpleNamespace(arch_image="archlinux@sha256:" + "f" * 64, notes_file=notes,
                               output_dir=output, channel_dir=self.root, public_key=self.root / "public.pem",
                               source_dir=self.root / "source", source_sha="a" * 40,
                               recipe_dir=self.root / "recipe", recipe_sha="b" * 40,
                               hands_dir=self.root / "maslow-os" if hands_dir == "default" else hands_dir, log_dir=log_dir)
        hands_summary = {"version": "0.1.0-5", "sourceRepository": "letsgomaslow/maslow-os", "sourceCommit": "9" * 40,
                         "archiveSha256": "8" * 64, "manifestSha256": "7" * 64,
                         "package": {"filename": "maslow-hands-0.1.0-5-any.pkg.tar.zst", "sha256": "6" * 64, "size": 3}}
        record = {"packageUrl": "https://github.com/package", "signatureUrl": "https://github.com/signature", "packageSize": len(donor_bytes)}
        commands = []

        def export(checkout, sha, destination, *subpaths):
            destination.mkdir()
            for subpath in subpaths:
                (destination / subpath).mkdir(parents=True)
            if "pkgbuilds/maslow-hands" in subpaths:
                (destination / "pkgbuilds/maslow-hands/PKGBUILD").write_text(f"_hands_commit={'9' * 40}\n_hands_archive_sha256={'8' * 64}\n")
            if destination.name == "source":
                (destination / "release").mkdir()
                (destination / "release/check-hands-bundle.py").write_text("")

        def download(url, target, limit):
            target.write_bytes(donor_bytes if url.endswith("package") else b"signature")

        def execute(argv, **kwargs):
            commands.append((argv, kwargs) if record_kwargs else argv)
            if argv[:2] == ["docker", "build"]:
                Path(argv[argv.index("--iidfile") + 1]).write_text("sha256:" + "e" * 64)
                self.assertEqual({path.name for path in Path(argv[-1]).iterdir()}, {"Dockerfile"})
                self.dockerfile = (Path(argv[-1]) / "Dockerfile").read_text()
            elif argv[:2] == ["docker", "run"]:
                if "stdout" in kwargs:
                    self.assertIs(kwargs["stderr"], subprocess.STDOUT)
                if "--inside-container-checks" in argv:
                    self.assertEqual(argv[argv.index("--user") + 1], "1000:1000")
                    self.assertFalse(any("dst=/output" in value for value in argv))
                    if "stdout" in kwargs:
                        kwargs["stdout"].write(b"checks output\n" if not checks_status else b"FAILED (failures=1)\n")
                    if checks_status:
                        raise subprocess.CalledProcessError(checks_status, argv)
                    return subprocess.CompletedProcess(argv, 0)
                if "stdout" in kwargs:
                    kwargs["stdout"].write(b"build output\n")
                mount = next(value for value in argv if "dst=/output" in value)
                staged = Path(mount.split("src=", 1)[1].split(",", 1)[0])
                (staged / "maslow-hub-0.3.3-2-any.pkg.tar.zst").write_bytes(package_bytes)
                (staged / "build-result.json").write_text(json.dumps({"version": "0.3.3", "release": "0.3.3-2", "voiceManifestSha256": "c" * 64,
                                                                      "hands": hands_summary if hands else None}))
            return subprocess.CompletedProcess(argv, 0)

        def has_recipe(argv, **kwargs):
            self.assertEqual(argv[3:5], ["cat-file", "-e"])
            return subprocess.CompletedProcess(argv, 0 if hands else 128)

        def archive(checkout, commit, expected, target):
            commands.append(["git", "-C", str(checkout), "archive", commit, expected])

        with mock.patch.object(builder, "donor_record", return_value=record), mock.patch.object(builder, "VOICE_SOURCE_SHA256", donor_sha), mock.patch.object(builder, "export_checkout", side_effect=export), mock.patch.object(builder, "download", side_effect=download), mock.patch.object(builder, "verify_signature"), mock.patch.object(builder, "run", side_effect=execute), mock.patch.object(builder.subprocess, "run", side_effect=has_recipe), mock.patch.object(builder, "hands_archive", side_effect=archive), mock.patch("builtins.print"):
            builder.build(args)
        review = json.loads((output / "review.json").read_text())
        self.assertEqual(review["source"]["commit"], args.source_sha)
        self.assertEqual(review["recipe"]["commit"], args.recipe_sha)
        self.assertEqual(review["package"]["sha256"], hashlib.sha256(package_bytes).hexdigest())
        return output, review, commands


if __name__ == "__main__":
    unittest.main()
