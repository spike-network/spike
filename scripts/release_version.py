"""Resolve a release once, before either architecture starts its build."""

import datetime as dt
import json
import os
import re
import subprocess


BUILD_TIMEZONE = dt.timezone(dt.timedelta(hours=8))


def resolve(package, commit, mode, tag, now):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("expected a full Git commit")
    base = re.split(r"[-+]", package, maxsplit=1)[0]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", base):
        raise ValueError("invalid Cargo version")
    if mode == "dev":
        if tag:
            raise ValueError("dev builds generate their own tag")
        stamp = now.astimezone(BUILD_TIMEZONE).strftime("%Y%m%d%H%M%S")
        return f"{base}-{stamp}-{commit[:8]}", "dev"
    if mode != "tag" or not re.fullmatch(
        r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?"
        r"(?:\+[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?", tag
    ):
        raise ValueError("expected an existing canonical SemVer tag")
    version = tag[1:]
    beta = re.fullmatch(re.escape(base) + r"-beta\.(0|[1-9][0-9]*)", version)
    if beta and package in (version, base):
        return version, "beta"
    if version != package:
        raise ValueError("tag does not match the Cargo version")
    if re.fullmatch(re.escape(base) + r"-[0-9]{12,14}-[a-f0-9]{8}", version):
        raise ValueError("use the dev workflow for timestamped builds")
    return version, "prerelease" if "-" in version.partition("+")[0] else "stable"


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def main():
    mode = os.environ["RELEASE_MODE"]
    tag = os.environ["RELEASE_TAG"]
    metadata = json.loads(
        command("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1")
    )
    package = next(p["version"] for p in metadata["packages"] if p["name"] == "spike-app")
    commit = command("git", "rev-parse", "HEAD^{commit}")
    version, channel = resolve(package, commit, mode, tag, dt.datetime.now(dt.timezone.utc))
    tag_object = commit
    if mode == "tag":
        ref = f"refs/tags/{tag}"
        if command("git", "rev-parse", ref + "^{commit}") != commit:
            raise ValueError("tag does not point at the checked out commit")
        tag_object = command("git", "rev-parse", ref)
    if mode == "dev" or os.environ["GITHUB_EVENT_NAME"] == "push":
        if os.environ["GITHUB_SHA"] not in (commit, tag_object):
            raise ValueError("checkout does not match the triggering revision")

    print(f"tag=v{version}")
    print(f"version={version}")
    print(f"channel={channel}")
    print(f"commit={commit}")
    print(f"tag_object={tag_object}")
    print("source_date_epoch=" + command("git", "show", "--no-patch", "--format=%ct", commit))


if __name__ == "__main__":
    main()
