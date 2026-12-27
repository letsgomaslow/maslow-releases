# Local release workstation

Any maintainer machine (the Lenovo today; the Mac can be set up the same way) can renew, prepare, verify and publish Hub staging releases without GitHub Actions. `tools/local-release.py` is a thin front end over the same reviewed tools the workflows use: `build-candidate.py`, `publish-candidate.py`, `renew/renew-channel.py`, `channel-data.py` and `verify-delivery.py`. There is one signing key and one signing implementation.

## Where things live

| What | Where | In Git? |
| --- | --- | --- |
| Release tools | this repository, at a clean committed revision | yes |
| Workstation paths | `~/.config/maslow-release/workstation.json` (600) | no |
| Encrypted private key | `<signingDir>/release-key.pem` (600, directory 700) | never |
| Public key | `<signingDir>/release.pem` (600), byte-identical to `bootstrap/release.pem` | public copy only |
| Run evidence | `<workDir>/runs/<UTC time>-<operation>/record.json` | no |
| Candidate builds | `<workDir>/runs/<UTC time>-prepare/candidate/` | no |

The passphrase is typed into OpenSSL's own prompt each time. It is never stored, passed as an argument or read by these tools. Any `HUB_SIGNING_PASSPHRASE` variable is removed before local signing.

## One-time setup

1. Python 3.12+, Git, OpenSSL, bsdtar, zstd, curl, Docker (for `prepare`) and an authenticated `gh`.
2. Clone `maslow-releases`, `maslow-hub`, `maslow-os-pkgs` and `maslow-os` (for Hands) as development checkouts, not installed runtime paths.
3. `python3 tools/local-release.py init --hub-checkout … --recipe-checkout … --hands-checkout …` (an existing configuration: add `"handsCheckout": "/abs/path/maslow-os"` to `workstation.json`).
4. Create the signing directory with mode 700 and copy the existing encrypted key and public key into it privately with mode 600. Never generate a replacement key.
5. `python3 tools/local-release.py fingerprint`: OpenSSL asks for the passphrase and the tool compares the private-key-derived fingerprint with the pinned `daacaa5aac138710a3950097b29a05abd3f69c9a8efad512321c45f3103d1ee4`.
6. `python3 tools/local-release.py doctor`

## Operations

- `verify [--candidate DIR]` (no key): fetches `signed-staging`, verifies both signed pairs, checks that Pages serves exactly that commit and, for a candidate, shows the sequence it would publish and the rollback releases it keeps.
- `renew [--no-push]`: re-signs the published channel with a fresh 30-day window. It changes only `sequence`, `generatedAt` and `expiresAt`.
- `prepare --source-sha … --recipe-sha … --note …` (no key): builds a review-only candidate in the isolated Arch container from detached worktrees at the exact commits. Developer checkouts are left untouched. It records the package checksum and the review digest. If the recipe commit has `pkgbuilds/maslow-hands`, maslow-hands is built first (see below) and the Hub carries it.
- `publish --candidate DIR --approve <review sha256> [--no-push]`: signs and publishes an approved candidate. It never runs without the exact reviewed digest; publish a new version only after the release owner approves that digest.

`--no-push` signs and verifies everything locally and publishes nothing. Use it to rehearse with the production key.
- `resume` (no passphrase): finishes an interrupted publish. `publish` keeps its signed files in the run folder before uploading. `resume` re-verifies them against the pinned key and the approved checksum, compares any draft assets byte for byte and uploads only missing ones (never replacing), publishes the release, checks the anonymous downloads and promotes the channel. It refuses if anyone has published since the run started.

## Hub 2.x with Hands inside

`build-candidate.py` decides from the recipe commit alone:

- **Recipe with `pkgbuilds/maslow-hands`** (maslow-os-pkgs `hands-v1`, Hub 2.1.0). On the host it makes the maslow-os archive that recipe pins (`git archive --format=tar --prefix=maslow-os/ <_hands_commit>`) from the commit object in `handsCheckout`, fetching the commit if needed, and refuses unless it reproduces `_hands_archive_sha256`. In the container it builds maslow-hands from that archive (never `MASLOW_HANDS_SRC`, whose builds `check-hands-bundle.py` rejects), runs its `check()`, lays out the bundle (`manifest.json` + `packages/`), runs the Hub source's `release/check-hands-bundle.py`, builds the Hub with `MASLOW_HANDS_BUNDLE` and the usual Voice bundle, and requires the built Hub's `/usr/share/maslow-hub/hands/` to be those exact bytes.
- **Recipe without it** (the 2.0.3 seed). No Hands is built and the Hub must carry no Hands payload.

The package release (`pkgver-pkgrel`) comes from the recipe and is checked against the built archives. The recipe's `pkgver` must equal the source's `release/version.json`, because `pkgver()` would otherwise rewrite it and makepkg would reset `pkgrel` to 1. The review is schema 2: it adds `release` (for example `2.1.0-5`) and `hands` (the maslow-os commit, the archive SHA-256, the maslow-hands package and bundle-manifest digests, or `null`). `publish` still accepts schema 1 reviews, which mean release `-1` and no Hands. `verify --candidate` and `publish` check the `hands` block against the package itself: the Hub's `/usr/share/maslow-hub/hands/manifest.json` must have `hands.manifestSha256` and name exactly `hands.package`, those package bytes must match, and that package's `/usr/share/maslow-hands/source.json` must be a pinned-archive build of `hands.sourceCommit` and `hands.archiveSha256`. A review with no `hands` (`null`, or schema 1) is refused if the package carries any Hands file.

### The Hub's tests in the container

Before packaging, `build-candidate.py` runs the Hub source's own tests (`python -m unittest discover -s tests` and `node tests/ui-contract-test.mjs`) in the build image the way the Hub's `release/check.sh` runs on Maslow OS and `.circleci/arch-check.sh` runs in CI: as the image's ordinary user `builder` (uid 1000, checked when the image is built), never root, with a private 0700 tmpfs `/run/user/1000` as `XDG_RUNTIME_DIR`, its own `HOME`, the default `TMPDIR` and umask 022. The Hub refuses uid 0 by design (`FREE_AI_CALLER_INVALID`), and its Free AI and Voice tests need that session layout, so a root run cannot pass whatever the source commit. The container keeps `--network none`, `--cap-drop ALL`, `no-new-privileges`, a read-only source mount and no output mount. For a Hub that carries Hands, the container also gets the pinned maslow-os archive (`hands-source.tar`, the one the Hands build uses) read-only, unpacks only `maslow-os/hands` into its private folder and sets `MASLOW_HANDS_ENGINE_SRC` to it, so the Hub's two Hands engine contract tests (the secret-folder list and the Hands Live settings check) run against the engine it ships instead of skipping. A Hub without Hands gets no archive and no `MASLOW_HANDS_ENGINE_SRC`; a value from the environment is never passed through. A Hub test may still skip itself for a reason it states; the run's `container-checks.log` lists any skip.

`prepare` keeps each container step's output in its run folder: `container-checks.log` (the Hub tests) and `container-build.log` (makepkg, bundle and payload checks). A failure names the log. `build-candidate.py` itself writes these only with `--log-dir`; without it (the Actions workflow) the output stays captured and never reaches a public log.

`prepare` stages the source, the Voice donor and the built package (about 0.5 GB each) under `$TMPDIR` (default `/tmp`). Where `/tmp` is a small or quota-limited tmpfs, the copy to the output fails with `Disk quota exceeded`; use a disk-backed temp folder: `mkdir -p -m 700 ~/.cache/maslow-release-tmp && TMPDIR=~/.cache/maslow-release-tmp python3 tools/local-release.py prepare …`.

The Hub source commit you prepare must still include the test fixes on maslow-hub `hands-v2-tests` (`8e34ace`, `7d8caf9`, `30da965`). Without `8e34ace`, `test_real_unreaped_zombie_is_terminal_not_unknown_or_router_authority` needs `/usr/lib/maslow-free-ai/node/bin/node`, which the build image does not have. That is not all `prepare` needs, though: before this tool ran the tests as an ordinary user, about 370 Free AI and Voice tests failed as root in the container even with those fixes. Push the source commit to `origin` first so `prepare` can fetch it.

`.github/workflows/release-hub.yml` has not been changed. It passes no `--hands-dir`, so it can still build the seed but refuses a Hands recipe.

### Release order on the channel

`publish` only accepts a version higher than every one in the manifest (0.3.5 at sequence 9), so:

1. `verify`
2. `prepare` the 2.0.3 seed (below). The release owner reviews `review.json` and approves its SHA-256.
3. `publish --candidate <run>/candidate --approve <digest>`. A person types the passphrase three times.
4. `prepare --source-sha <Hub 2.1.0 commit> --recipe-sha <maslow-os-pkgs hands-v1 commit> --note …`. The owner reviews `review.json`, including `hands.sourceCommit`, `hands.archiveSha256` and `hands.package.sha256`, and approves its digest.
5. `publish` it the same way, then `verify`.

Each `publish` can be rehearsed first with `--no-push`. That signs with the real key (so it still needs the passphrase) and publishes nothing.

### The 2.0.3 rollback seed

The laptops run `maslow-hub 2.0.3-2`. Hub's updater refuses to apply an update unless the signed manifest also lists the installed version as a rollback release (`ROLLBACK_SEED_REQUIRED`, install.py). That check compares the version without its pkgrel (updater.py `fields[1].split("-", 1)[0]`), so any signed 2.0.3 satisfies it. A rollback would then install that build, so the seed is rebuilt from the same sources the laptops came from (HUB-PLAN-2026-12-24 Phase 6.3):

- Hub source: `codex/hub-private-state-20261017` at `6eed636526c3dd39831ce0c3a32f5a98e5e4b6c2` (2.0.3), plus one test-only commit. Branch `hands-v2-seed-2.0.3` (tip `63c60431709c015c40e9c0547879cc5316b5ca89`) cherry-picks `8e34ace` on top of it, for the build image's missing Free AI node. `tests/` is not packaged, so the payload is unchanged. Push that branch and use its tip as `--source-sha`.
- Recipe: maslow-os-pkgs `codex/iso-blockers-20261017`, last Hub change `5438e25604fda95c98ead20475a43a855d5a927c` (`pkgver=2.0.3`, `pkgrel=2`). It has no maslow-hands.

```
python3 tools/local-release.py verify
python3 tools/local-release.py prepare \
  --source-sha <tip of maslow-hub hands-v2-seed-2.0.3> \
  --recipe-sha 5438e25604fda95c98ead20475a43a855d5a927c \
  --note "Maslow Hub 2.0.3 (2.0.3-2): rollback release for systems that run 2.0.3."
python3 tools/local-release.py verify --candidate ~/.local/share/maslow-release/runs/<stamp>-prepare/candidate
# release owner approves the printed reviewSha256, then a person runs:
python3 tools/local-release.py publish --candidate …/candidate --approve <reviewSha256>
```

The seed is not byte-identical to the installed package. It has a new build date, and it carries the reviewed Voice bundle under `/usr/share/maslow-hub/voice/`, like every candidate this tool builds. The laptops' 2.0.3-2 has no such directory.

## What only the owner or a person on site can do

- **Approve** each candidate by its `review.json` SHA-256 (`--approve`). Nothing here approves on the owner's behalf.
- **Type the passphrase** for `publish`, `renew` and `fingerprint` in a real terminal. It is never stored or passed in.
- **Push** the Hub source commits (`hands-v2-tests` work merged into the 2.1.0 source, `hands-v2-seed-2.0.3`) so that `prepare` can fetch them.
- **On the other laptop**, enroll the trust root once with `bootstrap-trust.py --fingerprint daacaa5aac138710a3950097b29a05abd3f69c9a8efad512321c45f3103d1ee4` (sudo, fingerprint checked out of band), install any missing dependencies with pacman, then Hub → Updates → Apply 2.1.0 and Hands → Install Hands (HUB-PLAN "The other laptop").

## Two workstations, one channel

Before signing, every operation:
1. fetches the latest `signed-staging`;
2. verifies it against the pinned key;
3. requires Pages to serve exactly those bytes, so an unfinished deployment from the other machine stops the run before any signature.

The new commit must directly extend that fetched commit. The tool checks the remote tip again and then performs a normal (fast-forward-only) push. If the other workstation published in between, the push fails; run the command again and it continues from the newer sequence. Nothing is ever force-pushed. `signed-staging` is protected against force-pushes and deletion for everyone, including admins. Sequences only increase, released assets are immutable and checksum tags never move.

## Publication path

Pages serves the `signed-staging` branch at the unchanged URL `https://letsgomaslow.github.io/maslow-releases/`. Bootstrap files, the index and every channel file stay byte-identical across the switch. `main` keeps its protections and its required Actions check. Branch Pages builds still ran under the 2026-10 Actions billing lock (verified 2026-10-09); if a build ever fails, the previously deployed site keeps serving and `verify` reports the mismatch.

## Tests

`python3 -m unittest discover -s tests -v` runs everything with disposable keys, a local bare repository standing in for GitHub and a local directory standing in for Pages. The archive-ownership tests run the Hub's actual policy when a Hub checkout is beside this one or `MASLOW_HUB_SRC` is set. Passing tests are not evidence of a real publication; only a recorded `renew`/`publish` run plus anonymous delivery and an installed Hub's acceptance are.
