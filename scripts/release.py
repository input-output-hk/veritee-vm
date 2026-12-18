#!/usr/bin/env python3
"""Prepare and publish official Veritee CLI and OS releases."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[1]
REPO = "input-output-hk/veritee-vm"
REPO_URL = f"https://github.com/{REPO}"
STABLE_VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
RELEASE_HEADING = re.compile(rf"^## (v{STABLE_VERSION}) \([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}\)$", re.M)
PROJECTS = {target: ROOT / "releases" / target for target in ("cli", "os")}
NAMES = {"cli": "Veritee CLI", "os": "Veritee OS"}


def command(*args, check=True, **options):
    return subprocess.run(args, cwd=ROOT, text=True, check=check, **options)


def changelog_notes(changelog, tag):
    sections = list(RELEASE_HEADING.finditer(changelog))
    for index, heading in enumerate(sections):
        if heading[1] == tag:
            end = sections[index + 1].start() if index + 1 < len(sections) else len(changelog)
            notes = changelog[heading.end():end].strip()
            if notes:
                return notes
    raise ValueError(f"CHANGELOG.md has no release notes for {tag}")


def prepare(target, version, draft):
    project = PROJECTS[target]
    changelog = (project / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"v{version}" in RELEASE_HEADING.findall(changelog):
        raise ValueError(f"CHANGELOG.md already has a section for v{version}")
    towncrier = (sys.executable, "-m", "towncrier", "build", "--config", ROOT / "towncrier.toml",
                 "--dir", project, "--name", NAMES[target], "--version", version)
    if target == "cli" and not draft:
        command(*towncrier, "--draft", stdout=subprocess.DEVNULL)
        command("poetry", "-C", ROOT / "cli", "version", version)
    option = "--draft" if draft else "--yes"
    command(*towncrier, option)


def source_tag(tag, commit, title):
    ref = f"refs/tags/{tag}"
    git_remote = ("git", "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential")
    remote = f"{REPO_URL}.git"

    def published_commit():
        refs = command(*git_remote, "ls-remote", "--tags", remote, ref, f"{ref}^{{}}",
                       capture_output=True).stdout
        objects = {name: sha for sha, name in (line.split() for line in refs.splitlines())}
        return objects.get(f"{ref}^{{}}", objects.get(ref))

    upstream = published_commit()
    if upstream is not None and upstream != commit:
        raise ValueError(f"{tag} already points to a different commit on GitHub")
    local = command("git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}",
                    capture_output=True, check=False)
    if local.returncode == 0 and local.stdout.strip() != commit:
        raise ValueError(f"Local {tag} already points to a different commit")
    if upstream is None:
        if local.returncode != 0:
            command("git", "tag", "-a", tag, commit, "-m", title)
        command(*git_remote, "push", remote, f"{ref}:{ref}")
        if published_commit() != commit:
            raise ValueError(f"{tag} did not resolve to the verified source commit on GitHub")


def release_info(tag):
    query = f".[] | select(.tag_name == {json.dumps(tag)})"
    response = command("gh", "api", "--paginate", f"repos/{REPO}/releases?per_page=100",
                       "--jq", query, capture_output=True).stdout
    matches = response.splitlines()
    if len(matches) > 1:
        raise ValueError(f"GitHub has multiple releases for {tag}")
    return json.loads(matches[0]) if matches else None


def github_release(tag, title, notes, assets, staging):
    info = release_info(tag)
    if info is None:
        notes_file = staging / "notes.md"
        notes_file.write_text(notes + "\n", encoding="utf-8")
        command("gh", "release", "create", tag, "--repo", REPO, "--verify-tag", "--draft",
                "--title", title, "--notes-file", notes_file)
        info = release_info(tag)
    if info is None or info["prerelease"] or (info["body"] or "").strip() != notes.strip():
        raise ValueError(f"Existing GitHub release {tag} has different release notes or status")

    existing_names = {asset["name"] for asset in info["assets"]}
    missing = [asset for asset in assets if asset.name not in existing_names]
    if missing:
        if not info["draft"]:
            raise ValueError(f"Published release {tag} is missing one or more OS assets")
        command("gh", "release", "upload", tag, *missing, "--repo", REPO)
    download = staging / "github"
    download.mkdir()
    patterns = [value for asset in assets for value in ("--pattern", asset.name)]
    command("gh", "release", "download", tag, "--repo", REPO, "--dir", download, *patterns)
    for asset in assets:
        if (download / asset.name).read_bytes() != asset.read_bytes():
            raise ValueError(f"GitHub asset {asset.name} differs from the verified release")
    if info["draft"]:
        latest = ("--latest=false",) if tag.startswith("cli-") else ()
        command("gh", "release", "edit", tag, "--repo", REPO, "--draft=false", *latest)
        info = release_info(tag)
        if info is None or info["draft"]:
            raise ValueError(f"GitHub did not confirm publication of {tag}")
    print(info["html_url"])


def os_release(version, key, staging):
    if not key or not re.fullmatch(r"[a-f0-9]{64}", key):
        raise ValueError("Pass the confirmed OS manifest SHA-256 with --os-key")
    selection_path = staging / "selection.json"
    command("veritee", "os-release", "select", "--key", key, "--output", selection_path,
            stdout=subprocess.DEVNULL)
    selection = json.loads(selection_path.read_bytes())
    manifest_bytes = selection["manifest"].encode("utf-8")
    if selection["chain_status"] != "confirmed" or hashlib.sha256(manifest_bytes).hexdigest() != key:
        raise ValueError("Warden has not confirmed the requested OS manifest")
    manifest = json.loads(manifest_bytes)
    if manifest["release_version"] != version:
        raise ValueError("The approved OS manifest must match the requested version")
    source = manifest["source"]
    commit = source["commit"]
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("The approved OS manifest must name a full Git commit")
    verified_commit, tree = command(
        "git", "rev-parse", f"{commit}^{{commit}}", f"{commit}^{{tree}}", capture_output=True,
    ).stdout.splitlines()
    if source != {"repository": REPO_URL, "commit": verified_commit, "tree": tree, "modified": False}:
        raise ValueError("The approved OS manifest must match a clean Veritee source commit and tree")
    output = staging / "os-release-manifest.json"
    output.write_bytes(manifest_bytes)
    reference = manifest["publication"]["reference"]
    return commit, [output], f"\n\n### OS image\n\n`{reference}`\n\nManifest SHA-256 `{key}`"


def cli_release(version, commit, staging):
    export = staging / "source"
    export.mkdir()
    archive = staging / "cli-source.tar"
    command("git", "archive", "--output", archive, commit, "cli")
    command("tar", "-xf", archive, "-C", export)
    project = export / "cli"
    config = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))
    if config["tool"]["poetry"]["version"] != version:
        raise ValueError("The requested version must match the committed CLI package version")

    dist = staging / "dist"
    epoch = command("git", "show", "-s", "--format=%ct", commit, capture_output=True).stdout.strip()
    build_env = {name: value for name, value in os.environ.items() if name not in ("GH_TOKEN", "GITHUB_TOKEN")}
    command(sys.executable, "-m", "build", "--no-isolation", "--outdir", dist, project,
            env=dict(build_env, SOURCE_DATE_EPOCH=epoch))
    wheels = list(dist.glob("*.whl"))
    sdists = list(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise ValueError("The CLI build must produce a wheel and source distribution")
    return wheels + sdists, ""


def publish(target, version, os_key, dry_run):
    notes_commit = command("git", "rev-parse", "HEAD", capture_output=True).stdout.strip()
    changelog_path = (PROJECTS[target] / "CHANGELOG.md").relative_to(ROOT)
    changelog = command("git", "show", f"{notes_commit}:{changelog_path.as_posix()}", capture_output=True).stdout
    heading = f"v{version}"
    notes = changelog_notes(changelog, heading)
    tag = f"cli-{heading}" if target == "cli" else heading
    title = f"{NAMES[target]} {heading}"

    with tempfile.TemporaryDirectory(prefix="veritee-release-") as directory:
        staging = Path(directory)
        if target == "os":
            commit, assets, details = os_release(version, os_key, staging)
        else:
            commit = notes_commit
            assets, details = cli_release(version, commit, staging)
        notes += f"\n\nSource commit `{commit}`{details}"
        if dry_run:
            print(notes)
            return
        source_tag(tag, commit, title)
        github_release(tag, title, notes, assets, staging)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    notes = commands.add_parser("prepare", help="Render the changelog and prepare the package version")
    notes.add_argument("--draft", action="store_true", help="Preview the notes without consuming fragments")
    release = commands.add_parser("publish", help="Publish the Git tag and GitHub release")
    release.add_argument("--os-key", help="Warden-confirmed OS manifest SHA-256, required for an OS release")
    release.add_argument("--dry-run", action="store_true", help="Verify inputs and print the release notes")
    for action in (notes, release):
        action.add_argument("target", choices=PROJECTS)
        action.add_argument("version", help="Stable version such as 0.7.2")
    args = parser.parse_args()
    try:
        version = args.version.removeprefix("v")
        if not re.fullmatch(STABLE_VERSION, version):
            raise ValueError("Use a stable version such as 0.7.2")
        if args.action == "prepare":
            prepare(args.target, version, args.draft)
        else:
            publish(args.target, version, args.os_key, args.dry_run)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
