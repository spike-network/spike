import datetime as dt
import io
import os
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
