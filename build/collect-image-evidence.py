#!/usr/bin/env python3
"""Identify the platform image in an archive produced by the pinned Docker exporter."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile


INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def inspect_descriptor(reference, platform=None):
    command = ["docker", "image", "inspect", "--format", "{{json .Descriptor}}"]
    if platform:
        command += ["--platform", platform]
    return json.loads(subprocess.check_output([*command, reference]))


def repository_name(reference):
    repository = reference.split("@", 1)[0]
    path = repository.split("/")
    path[-1] = path[-1].split(":", 1)[0]
    if len(path) == 1 or ("." not in path[0] and ":" not in path[0] and path[0] != "localhost"):
        path.insert(0, "docker.io")
    if path[0] in ("docker.io", "index.docker.io"):
        path[0] = "docker.io"
        if len(path) == 2:
            path.insert(1, "library")
    return "/".join(path)


def json_member(archive, name):
    member = archive.getmember(name)
    if not member.isfile() or not 0 < member.size <= 16 * 1024 * 1024:
        raise ValueError(f"Invalid Docker archive member {name}")
    with archive.extractfile(member) as stream:
        data = stream.read()
    return data, json.loads(data, object_pairs_hook=unique_object)


def unique_object(items):
    value = {}
    for key, entry in items:
        if key in value:
            raise ValueError(f"Duplicate Docker manifest key: {key}")
        value[key] = entry
    return value


def blob_name(digest):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("Unsupported Docker descriptor digest")
    return "blobs/sha256/" + digest[7:]


def json_blob(archive, digest):
    data, value = json_member(archive, blob_name(digest))
    if hashlib.sha256(data).hexdigest() != digest[7:]:
        raise ValueError("Docker archive blob digest mismatch")
    return data, value


def collect(reference, role, archive_path, output):
    platform = "linux/amd64"
    target = inspect_descriptor(reference)
    selected = inspect_descriptor(reference, platform)
    top_digest = target["digest"]
    manifest_digest = selected["digest"]
    index_digest = top_digest if target["mediaType"] in INDEX_TYPES else None
    if selected["mediaType"] not in MANIFEST_TYPES or (index_digest is None and top_digest != manifest_digest):
        raise ValueError("Docker did not select a supported platform manifest")
    if "@" in reference and reference.rsplit("@", 1)[1] != top_digest:
        raise ValueError("Docker pull disagrees with the requested digest")

    with tarfile.open(archive_path, "r:") as archive:
        _, exported_index = json_member(archive, "index.json")
        if [item["digest"] for item in exported_index["manifests"]] != [top_digest]:
            raise ValueError("Docker archive disagrees with the pulled image")
        if index_digest:
            index_bytes, index = json_blob(archive, index_digest)
            candidates = [
                row["digest"] for row in index["manifests"]
                if row.get("platform", {}).get("os") == "linux"
                and row.get("platform", {}).get("architecture") == "amd64"
            ]
            if candidates != [manifest_digest]:
                raise ValueError("Docker index does not identify a unique linux/amd64 manifest")
        manifest_bytes, manifest = json_blob(archive, manifest_digest)
        config_digest = manifest["config"]["digest"]
        _, config = json_blob(archive, config_digest)
        if (config["os"], config["architecture"]) != ("linux", "amd64"):
            raise ValueError("Docker config disagrees with the selected platform")
        _, legacy_manifest = json_member(archive, "manifest.json")
        if [entry["Config"] for entry in legacy_manifest] != [blob_name(config_digest)]:
            raise ValueError("Docker archive contains an unexpected image config")

    repository = repository_name(reference)
    output.mkdir()
    (output / "manifest.json").write_bytes(manifest_bytes)
    if index_digest:
        (output / "index.json").write_bytes(index_bytes)
    (output / "image.json").write_text(json.dumps({
        "role": role,
        "archive": archive_path.name,
        "original_reference": reference,
        "pull_reference": f"{repository}@{top_digest}",
        "reference": f"{repository}@{manifest_digest}",
        "manifest_digest": manifest_digest,
        "index_digest": index_digest,
        "config_digest": config_digest,
        "platform": platform,
    }))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference")
    parser.add_argument("role")
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    collect(args.reference, args.role, args.archive, args.output)
