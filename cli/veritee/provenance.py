"""Local build evidence for the native base OS and deployable VM recipes."""

from contextlib import contextmanager
import fcntl
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

from .os_release import canonical, digest, file_descriptor, source_identity
from .os_release_carrier import read_json
from .packaging_validation import source_tree


BUILD_SPEC = "build-spec.json"
DEPENDENCY_MANIFEST = "dependency-manifest.json"
PROFILE = "veritee-native-local"
SYFT_VERSION = "1.57.2"
SYFT_SCHEMA_VERSION = "16.1.13"


def canonical_bytes(value):
    return canonical(value).encode("utf-8")


def write_canonical(path, value):
    path.write_bytes(canonical_bytes(value))


def content_digest(value):
    return "sha256:" + digest(canonical_bytes(value))


def evidence_json(path):
    return read_json(path.read_bytes())


def checkout_identity(repo):
    return source_identity(repo) if (repo / ".git").exists() else None


def hex_sha256(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("Invalid provenance SHA-256 value")
    return value


@contextmanager
def locked_output(output):
    output.mkdir(parents=True, exist_ok=True)
    with (output / ".provenance.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


@contextmanager
def capture(output):
    with locked_output(output):
        with tempfile.TemporaryDirectory(prefix=".provenance-", dir=output) as directory:
            yield Path(directory)


def invalidate(output):
    for name in (BUILD_SPEC, DEPENDENCY_MANIFEST, "rootfs.packages.json", "initrd.packages.json",
                 "app-disk.partitions.json"):
        (output / name).unlink(missing_ok=True)


def invalidate_on_disk_change(output, raw_sha256):
    manifest = output / DEPENDENCY_MANIFEST
    if manifest.is_file():
        try:
            if evidence_json(manifest)["measurements"]["raw_disk_sha256"] == raw_sha256:
                return
        except (ValueError, KeyError, TypeError):
            pass
        invalidate(output)


def retain(output, path):
    """Keep local evidence by content hash, with no mutable registry tag or host path."""
    descriptor = file_descriptor(path)
    relative = Path("provenance", "sha256", descriptor["sha256"], path.name)
    target = output / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.is_file() or file_descriptor(target) != descriptor:
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                with path.open("rb") as source:
                    shutil.copyfileobj(source, stream)
                stream.close()
                temporary.replace(target)
            finally:
                temporary.unlink(missing_ok=True)
    return {**descriptor, "path": relative.as_posix()}


def private_input(path):
    name = path.name.lower()
    if ("secrets" in path.parts or name.startswith(".env") or name.endswith((".key", ".p12", ".pfx", ".env"))
            or name in {"temenos_app_key", "veritee_app_key", "credentials.json", "id_ed25519", "id_rsa", "privkey.pem"}):
        return True
    # PEM markers can also appear in files named like ordinary configuration.
    with path.open("rb") as stream:
        return any(b"-----BEGIN " in line and b"PRIVATE KEY-----" in line for line in stream)


def capture_prepared_inputs(inputs, evidence):
    """Read the frozen staging tree, after CLI preparation and before disk assembly."""
    project = inputs / "project"
    tree = source_tree(project)
    files = []
    omitted = False
    with tarfile.open(evidence / "prepared-inputs.tar", "w") as archive:
        for name in sorted([*tree["directories"], *tree["files"]]):
            path = project / name
            if "secrets" in Path(name).parts or (name in tree["files"] and private_input(path)):
                omitted = True
                continue
            info = archive.gettarinfo(str(path), arcname=name)
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ""
            if info.isfile():
                with path.open("rb") as stream:
                    archive.addfile(info, stream)
                files.append({"path": name, "sha256": tree["files"][name], "mode": info.mode})
            else:
                archive.addfile(info)
    write_canonical(evidence / "prepared-files.json", {"files": files, "excluded_private_inputs": omitted})
    write_canonical(evidence / "base-disk.json", file_descriptor(inputs / "os.raw"))


def input_files(output, directory):
    return [
        {"input_path": path.relative_to(directory).as_posix(), **retain(output, path)}
        for path in sorted(directory.rglob("*")) if path.is_file()
    ]


def spec_for_build(repo, output, evidence, source, artifact_type):
    if checkout_identity(repo) != source:
        raise ValueError("Source changed during provenance collection")
    recipe = evidence_json(evidence / "recipe.json")
    recipe["dockerfile_digest"] = "sha256:" + file_descriptor(repo / "build/Dockerfile")["sha256"]
    recipe["environment"] = evidence_json(evidence / "build-environment.json")
    recipe["tools"] = evidence_json(evidence / "host-tools.json")
    inputs = []
    runner = "azure-snp-os.sh" if artifact_type == "base_os" else "app-disk.sh"
    for name in ("build/Dockerfile", "build/" + runner, "scripts/compute_expected_pcr4.py"):
        path = repo / name
        inputs.append({"input_path": path.relative_to(repo).as_posix(), **retain(output, path)})
    for name in ("builder.packages.tsv", "docker-apt-lock.json"):
        inputs.append({"input_path": name, **retain(output, evidence / name)})
    if artifact_type == "base_os":
        inputs += input_files(output, evidence / "rendered")
    else:
        inputs += input_files(output, evidence / "repart")
        for name in ("app-images.conf", "prepared-inputs.tar"):
            inputs.append({"input_path": name, **retain(output, evidence / name)})
    limitations = []
    if source is None:
        source = {}
        limitations.append("source_revision_unavailable")
    elif source["modified"]:
        limitations.append("modified_source_bundle_unavailable")
    else:
        source = dict(source)
        archive = evidence / "source.tar.gz"
        subprocess.run(["git", "archive", "--format=tar.gz", "--output", str(archive), source["commit"]],
                       cwd=repo, check=True)
        source["bundle"] = retain(output, archive)
    return {
        "version": 1, "evidence_profile": PROFILE, "artifact_type": artifact_type,
        "source": source, "recipe": recipe, "images": [],
        "inputs": sorted(inputs, key=lambda row: row["input_path"]), "limitations": limitations,
    }


def scan_inventory(output, evidence, directory, image, scanner):
    """Project the pinned scanner report onto stable, scoped package facts."""
    data = evidence_json(directory / "syft.json")
    if (data["source"]["type"] != "image" or data["source"]["metadata"]["imageID"] != image["config_digest"]
            or data["descriptor"]["name"] != "syft" or data["descriptor"]["version"] != SYFT_VERSION
            or data["schema"]["version"] != SYFT_SCHEMA_VERSION
            or not isinstance(data["artifacts"], list)):
        raise ValueError("Scanner report disagrees with the packaged image or scanner profile")
    packages = {}
    for row in data["artifacts"]:
        package = {key: row[key] for key in ("name", "version", "type", "purl") if key in row}
        package["locations"] = sorted({item["path"] for item in row["locations"]})
        metadata = row.get("metadata") or {}
        for key in ("architecture", "source", "sourceVersion"):
            if metadata.get(key):
                package[key] = metadata[key]
        packages[content_digest(package)] = package
    report = evidence / ("scan-" + image["archive"] + ".json")
    write_canonical(report, {
        "version": 1, "syft_schema_version": data["schema"]["version"],
        "scanner": scanner, "manifest_digest": image["manifest_digest"], "config_digest": image["config_digest"],
        "packages": [packages[key] for key in sorted(packages)],
    })
    return retain(output, report), packages


def package_inventory(output, evidence, manifest_name, scope):
    data = evidence_json(output / manifest_name)
    if data["manifest_version"] != 1 or not data["packages"]:
        raise ValueError(f"Unsupported or empty mkosi inventory for {scope}")
    data["packages"].sort(key=lambda row: (row["name"], row["architecture"], row["version"]))
    path = evidence / (scope + ".packages.json")
    write_canonical(path, data)
    descriptor = retain(output, path)
    packages = [
        {
            "id": f"os:{scope}:{row['name']}:{row['architecture']}", "scope": f"os_{scope}",
            "type": row["type"], "name": row["name"], "version": row["version"],
            "architecture": row["architecture"], "evidence_class": "observed_mkosi_package",
            "evidence": descriptor,
        }
        for row in data["packages"]
    ]
    docker_lock = evidence_json(evidence / "docker-apt-lock.json")
    docker_packages = {
        (row["name"], row["version"], row["architecture"]): row for row in docker_lock["packages"]
    }
    for package in packages:
        key = (package["name"], package["version"], package["architecture"])
        if key in docker_packages:
            row = docker_packages[key]
            package["deb_sha256"] = hex_sha256(row["sha256"])
            package["archive_path"] = "veritee-os/docker-apt/packages/" + row["filename"]
    return descriptor, packages


def output_measurements(output, evidence, raw_disk_sha256):
    boot = evidence_json(evidence / "boot.json")
    pcr4 = hex_sha256(evidence_json(output / "pcrs.json")["measurements"]["4"])
    replay = bytes(32)
    for event in boot["pcr4_event_digests"]:
        replay = hashlib.sha256(replay + bytes.fromhex(hex_sha256(event))).digest()
    if len(boot["pcr4_event_digests"]) != 3 or replay.hex() != pcr4:
        raise ValueError("Provenance boot events disagree with PCR4")
    return {
        "pcr4": pcr4, "pcr4_bank": "sha256", "pcr4_profile": "azure_cvm",
        "os_root_verity_hash": hex_sha256(boot["os_root_verity_hash"]),
        "raw_disk_sha256": hex_sha256(raw_disk_sha256),
    }, retain(output, evidence / "boot.json")


def publish(output, evidence, spec, measurements, components, relationships, retained):
    ids = {row["id"] for row in components}
    if len(ids) != len(components) or any(row["from"] not in ids or row["to"] not in ids for row in relationships):
        raise ValueError("Invalid provenance component graph")
    manifest = {
        "version": 1, "evidence_profile": PROFILE, "artifact_type": spec["artifact_type"],
        "build_spec_digest": content_digest(spec), "measurements": measurements,
        "components": sorted(components, key=lambda row: row["id"]),
        "relationships": sorted(relationships, key=lambda row: (row["from"], row["relation"], row["to"])),
        "evidence": retained, "limitations": spec["limitations"],
    }
    if "base_os" in spec:
        manifest["base_os"] = spec["base_os"]
    write_canonical(evidence / BUILD_SPEC, spec)
    write_canonical(evidence / DEPENDENCY_MANIFEST, manifest)
    for path in (BUILD_SPEC, DEPENDENCY_MANIFEST):
        retain(output, evidence / path)
        (evidence / path).replace(output / path)


def emit_base_os(repo, output, evidence, source, raw_disk_sha256):
    spec = spec_for_build(repo, output, evidence, source, "base_os")
    measurements, boot = output_measurements(output, evidence, raw_disk_sha256)
    spec["limitations"] += ["package_archive_resolution_incomplete", "full_boot_and_verity_inventory_pending"]
    retained = {"boot": boot}
    components, relationships = [
        {"id": "os:uki", "type": "uki", "scope": "esp", "evidence_class": "observed_build_output", "evidence": boot},
        {"id": "vendor:azure-firmware", "type": "firmware", "scope": "external_runtime",
         "evidence_class": "vendor_opaque", "reason": "Firmware and live launch evidence are outside this build"},
    ], []
    for scope, name in (("rootfs", "disk.manifest"), ("initrd", "initrd.manifest")):
        retained[scope], packages = package_inventory(output, evidence, name, scope)
        (evidence / (scope + ".packages.json")).replace(output / (scope + ".packages.json"))
        components.append({"id": "os:" + scope, "type": "filesystem", "scope": "base_os",
                           "evidence_class": "observed_build_output", "evidence": retained[scope]})
        components.extend(packages)
        relationships.extend({"from": "os:" + scope, "relation": "contains", "to": row["id"]} for row in packages)
    publish(output, evidence, spec, measurements, components, relationships, retained)


def emit_deployable_vm(repo, output, evidence, source, selected_os, raw_hash, vhd_hash):
    spec = spec_for_build(repo, output, evidence, source, "deployable_vm")
    os_entry = selected_os["entry"]
    base_disk = evidence_json(evidence / "base-disk.json")
    if base_disk["sha256"] != os_entry["raw_disk_sha256"]:
        raise ValueError("Packaged base OS bytes differ from the selected OS release")
    release = evidence / "os-release-manifest.json"
    release.write_bytes(selected_os["manifest"].encode("utf-8"))
    release_descriptor = retain(output, release)
    if release_descriptor["sha256"] != selected_os["os_key"]:
        raise ValueError("Packaged OS release manifest commitment mismatch")
    base_reference = evidence_json(release)["publication"]["reference"]
    spec["base_os"] = {
        "reference": base_reference,
        "image_manifest_digest": base_reference.rsplit("@", 1)[1],
        "release_version": os_entry["release_version"],
        "attestation_mode": os_entry["attestation_mode"],
        "release_manifest": release_descriptor,
        "release_manifest_digest": "sha256:" + selected_os["os_key"],
        "raw_disk_sha256": base_disk["sha256"],
    }
    spec["limitations"] += ["base_os_dependency_inventory_unavailable", "container_source_build_unverified",
                            "full_boot_and_verity_inventory_pending"]
    spec["scanner"] = {
        "name": "syft", "version": SYFT_VERSION, "scope": "squashed", "platform": "linux/amd64",
        "image": (evidence / "syft-image.txt").read_text().strip(),
        "binary_sha256": hex_sha256((evidence / "syft.sha256").read_text().strip()),
        "settings": retain(output, evidence / "syft.yaml"), "normalization_version": 1,
    }
    prepared = evidence_json(evidence / "prepared-files.json")
    if prepared["excluded_private_inputs"]:
        spec["limitations"].append("private_prepared_inputs_excluded")
    retained = {"prepared_files": retain(output, evidence / "prepared-files.json"),
                "packaged_files": input_files(output, evidence / "packaged-files")}
    measurements, retained["boot"] = output_measurements(output, evidence, raw_hash)
    if measurements["pcr4"] != os_entry["pcr4"]:
        raise ValueError("Provenance PCR4 differs from the selected base OS")
    measurements.update(
        application_root_hash=hex_sha256(evidence_json(output / "pcrs.json")["application_root_hash"]),
        vhd_sha256=hex_sha256(vhd_hash),
    )
    partitions = evidence / "app-disk.partitions.json"
    shutil.copyfile(output / "disk.manifest", partitions)
    retained["partitions"] = retain(output, partitions)
    partitions.replace(output / partitions.name)
    components = [
        {"id": "app:disk", "type": "dm_verity_partition", "scope": "application_disk",
         "evidence_class": "observed_build_output", "root_hash": measurements["application_root_hash"],
         "evidence": retained["partitions"]},
        {"id": "os:image", "type": "os_disk_image", "scope": "base_os_input",
         "evidence_class": "verified_release_identity", **spec["base_os"]},
    ]
    relationships = []
    for directory in sorted((evidence / "images").iterdir()):
        image = evidence_json(directory / "image.json")
        image["manifest"] = retain(output, directory / "manifest.json")
        if image["index_digest"] is not None:
            image["index"] = retain(output, directory / "index.json")
        spec["images"].append(image)
        component_id = "app:image:" + image["archive"]
        report, packages = scan_inventory(output, evidence, directory, image, spec["scanner"])
        components.append({
            **image, "id": component_id, "type": "container_image", "scope": "application_disk",
            "evidence_class": "observed_container_inventory", "source_build": "unverified",
            "inventory": report,
            "archive_sha256": hex_sha256((directory / "archive.sha256").read_text().strip()),
        })
        relationships.append({"from": "app:disk", "relation": "contains", "to": component_id})
        for key, package in packages.items():
            package_id = f"{component_id}:package:{key}"
            components.append({
                **package, "id": package_id, "scope": "application_disk",
                "evidence_class": "observed_container_package", "evidence": report,
            })
            relationships.append({"from": component_id, "relation": "contains", "to": package_id})
    if sum(image["role"] == "dapp" for image in spec["images"]) != 1:
        raise ValueError("Expected one packaged DApp image")
    spec["images"].sort(key=lambda row: (row["role"], row["manifest_digest"], row["archive"]))
    publish(output, evidence, spec, measurements, components, relationships, retained)
