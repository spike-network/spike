import datetime as dt
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from release_version import main, resolve


class ReleaseVersionTests(unittest.TestCase):
    commit = "3dc506c7" + "0" * 32
    now = dt.datetime(2026, 12, 31, 16, 0, 5, tzinfo=dt.timezone.utc)

    def test_dev_uses_one_utc_plus_eight_build_time_and_short_commit(self):
        self.assertEqual(
            resolve("0.1.0", self.commit, "dev", "", self.now),
            ("0.1.0-20270101000005-3dc506c7", "dev"),
        )

    def test_tagged_releases_and_legacy_exact_matches(self):
        for package, version, channel in [
            ("0.1.0", "0.1.0", "stable"),
            ("0.1.0", "0.1.0-beta.12", "beta"),
            ("0.1.0-beta.2", "0.1.0-beta.2", "beta"),
            ("0.1.0-rc.1", "0.1.0-rc.1", "prerelease"),
            ("0.1.0+build-3", "0.1.0+build-3", "stable"),
            ("0.1.0-rc--a.01b", "0.1.0-rc--a.01b", "prerelease"),
            ("0.1.0+build--3.001", "0.1.0+build--3.001", "stable"),
            ("0.1.0--+--", "0.1.0--+--", "prerelease"),
        ]:
            self.assertEqual(
                resolve(package, self.commit, "tag", f"v{version}", self.now),
                (version, channel),
            )

    def test_invalid_identifiers_are_rejected_even_on_an_exact_match(self):
        for version in [
            "00.1.0", "0.01.0", "0.1.00", "0.1.0-", "0.1.0+",
            "0.1.0-rc.01", "0.1.0-rc..1", "0.1.0-rc.", "0.1.0-.rc",
            "0.1.0+build..1", "0.1.0+.build", "0.1.0+build_", "0.1.0+build.",
        ]:
            with self.subTest(version=version), self.assertRaises(ValueError):
                resolve(version, self.commit, "tag", f"v{version}", self.now)

    def test_cannot_override_the_version_or_supply_a_dev_tag(self):
        for mode, tag in [
            ("tag", ""),
            ("tag", "v0.2.0"),
            ("tag", "v0.1.0-beta.01"),
            ("tag", "v0.2.0-beta.1"),
            ("tag", "v0.1.0-beta.1\nchannel=stable"),
            ("tag", "v0.1.0-20270101000005-3dc506c7"),
            ("dev", "v0.1.0"),
        ]:
            with self.assertRaises(ValueError):
                resolve("0.1.0", self.commit, mode, tag, self.now)

    @unittest.skipUnless(sys.platform == "linux", "release packaging uses GNU tar")
    def test_native_archives_keep_executable_modes_and_only_linux_ships_apply(self):
        package = Path(__file__).resolve().with_name("package-release.sh")

        def build(binary, target):
            return subprocess.run(
                [package, binary, target, "1.2.3", "v1.2.3", self.commit, binary.parent],
                env=dict(os.environ, SOURCE_DATE_EPOCH="1700000000", TMPDIR=str(binary.parent)),
                capture_output=True, text=True,
            )

        for arch in ("x86_64", "aarch64"):
            for platform, program, needs_apply in [
                ("apple-darwin", "spike", False),
                ("pc-windows-msvc", "spike.exe", False),
                ("unknown-linux-musl", "spike", True),
                ("unknown-linux-musl-mimalloc", "spike", True),
            ]:
                target = f"{arch}-{platform}"
                with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                    binary = Path(tmp, program)
                    binary.write_bytes(b"mock-cli")
                    binary.chmod(0o755)
                    if needs_apply:
                        missing = build(binary, target)
                        self.assertNotEqual(missing.returncode, 0)
                        self.assertIn("spike-apply", missing.stderr)
                        apply = Path(tmp, "spike-apply")
                        apply.write_bytes(b"mock-apply")
                        apply.chmod(0o755)
                    result = build(binary, target)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    prefix = f"spike-v1.2.3-{target}/"
                    with tarfile.open(result.stdout.strip()) as archive:
                        self.assertEqual(archive.getmember(prefix + program).mode, 0o755)
                        self.assertEqual(archive.extractfile(prefix + program).read(), b"mock-cli")
                        self.assertEqual(prefix + "spike-apply" in archive.getnames(), needs_apply)
                        self.assertEqual(prefix + "systemd" in archive.getnames(), needs_apply)
                        self.assertIn(f"target={target}\n", archive.extractfile(prefix + "VERSION").read().decode())

    def test_cleanup_owns_the_draft_even_when_create_loses_its_response(self):
        workflow = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
        script = textwrap.dedent(workflow.read_text().rsplit("        run: |\n", 1)[1])
        stub = r'''
set -eu
gh() {
    case "$1 $2" in
        "api "*) echo "refs/tags/$RELEASE_TAG $TAG_OBJECT" ;;
        "release view") test -f draft && cat draft ;;
        "release create")
            if [[ $MODE == conflict ]]; then echo mock-other > draft; return 1; fi
            echo "${!#}" > draft
            [[ $MODE != lost ]] ;;
        "release delete") mv draft deleted ;;
        "release upload") [[ $MODE != upload ]] ;;
        "release edit")
            [[ "$*" == *"--title Spike $RELEASE_TAG" ]]
            mv draft published ;;
        *) exit 99 ;;
    esac
}
'''
        for mode in ("lost", "upload", "conflict", "success"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root:
                env = dict(PATH=os.environ["PATH"], MODE=mode, GH_REPO="mock-repo",
                           RELEASE_TAG="v0.1.0", RELEASE_VERSION="0.1.0", RELEASE_CHANNEL="stable",
                           GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2", GITHUB_JOB="publish",
                           GITHUB_STEP_SUMMARY="summary", TAG_OBJECT=self.commit)
                Path(root, "dist").mkdir()
                Path(root, "dist/SHA256SUMS").touch()
                result = subprocess.run(["bash", "-c", stub + script], cwd=root, env=env,
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode == 0, mode == "success", result.stderr)
                self.assertEqual(Path(root, "deleted").exists(), mode in ("lost", "upload"))
                self.assertEqual(Path(root, "draft").exists(), mode == "conflict")
                self.assertEqual(Path(root, "published").exists(), mode == "success")

    def test_annotated_tag_keeps_both_object_and_commit_and_rejects_retargeting(self):
        tag_object = "f" * 40
        env = dict(
            RELEASE_MODE="tag", RELEASE_TAG="v0.1.0", GITHUB_EVENT_NAME="push",
            GITHUB_SHA=tag_object,
        )
        metadata = '{"packages":[{"name":"spike-app","version":"0.1.0"}]}'
        outputs = [metadata, self.commit, self.commit, tag_object, "123"]
        result = io.StringIO()
        with patch.dict(os.environ, env), patch("release_version.command", side_effect=outputs):
            with redirect_stdout(result):
                main()
        self.assertIn(f"tag_object={tag_object}\n", result.getvalue())
        self.assertIn(f"commit={self.commit}\n", result.getvalue())

        for changed in ([metadata, self.commit, "a" * 40], [*outputs[:3], "b" * 40]):
            with patch.dict(os.environ, env), patch("release_version.command", side_effect=changed):
                with self.assertRaises(ValueError):
                    main()


if __name__ == "__main__":
    unittest.main()
