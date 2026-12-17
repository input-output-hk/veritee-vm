import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

from veritee import os_release, provenance


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.repo, self.output, self.evidence = (root / name for name in ("repo", "output", "evidence"))
        for directory in (self.repo, self.output, self.evidence, self.repo / "build", self.repo / "scripts"):
            directory.mkdir()
        for name in ("Dockerfile", "azure-snp-os.sh", "app-disk.sh"):
            (self.repo / "build" / name).write_text("fixture\n")
        (self.repo / "scripts/compute_expected_pcr4.py").write_text("fixture\n")
        for command in (
            ["init", "-q"], ["add", "."],
            ["-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false",
             "commit", "-qm", "Fixture"],
        ):
            subprocess.run(["git", *command], cwd=self.repo, check=True)
        self.source = os_release.source_identity(self.repo)
        event = "a" * 64
        replay = bytes(32)
        for _ in range(3):
            replay = hashlib.sha256(replay + bytes.fromhex(event)).digest()
        self.pcr4 = replay.hex()
        self.write_json(self.output / "pcrs.json", {"measurements": {"4": self.pcr4}})
        self.write_json(self.evidence / "boot.json", {
            "os_root_verity_hash": "b" * 64, "pcr4_event_digests": [event] * 3,
        })
        self.write_json(self.evidence / "recipe.json", {"action": "test"})
        self.write_json(self.evidence / "host-tools.json", {"docker": "fixture"})
        self.write_json(self.evidence / "build-environment.json", {"SOURCE_DATE_EPOCH": "946684800"})
        self.write_json(self.evidence / "docker-apt-lock.json", {"packages": []})
        (self.evidence / "builder.packages.tsv").write_text("fixture\n")

    def write_json(self, path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def read_descriptor(self, descriptor):
        data = (self.output / descriptor["path"]).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), descriptor["sha256"])
        self.assertEqual(len(data), int(descriptor["size"]))
        return data

    def documents(self):
        spec_path = self.output / provenance.BUILD_SPEC
        manifest_path = self.output / provenance.DEPENDENCY_MANIFEST
        spec, manifest = (json.loads(path.read_bytes()) for path in (spec_path, manifest_path))
        self.assertEqual(spec_path.read_bytes(), provenance.canonical_bytes(spec))
        self.assertEqual(manifest_path.read_bytes(), provenance.canonical_bytes(manifest))
        self.assertEqual(manifest["build_spec_digest"], provenance.content_digest(spec))
        return spec, manifest

    def test_base_os_preserves_distinct_inventory_and_canonical_order(self):
        packages = [
            {"type": "deb", "name": name, "version": "1:2.3-4ubuntu5", "architecture": "amd64"}
            for name in ("openssl", "libc6")
        ]
        boot = self.output / "disk.raw"
        boot.write_bytes(b"unchanged disk")
        raw_hash = hashlib.sha256(boot.read_bytes()).hexdigest()
        for name, entries in (("disk.manifest", packages), ("initrd.manifest", packages[:1])):
            self.write_json(self.output / name, {"manifest_version": 1, "packages": entries})
        provenance.emit_base_os(self.repo, self.output, self.evidence, self.source, raw_hash)
        spec, manifest = self.documents()
        self.assertEqual(manifest["measurements"]["raw_disk_sha256"], raw_hash)
        self.assertNotIn("application_root_hash", manifest["measurements"])
        for scope, count in (("rootfs", 2), ("initrd", 1)):
            retained = self.read_descriptor(manifest["evidence"][scope])
            self.assertEqual(retained, (self.output / f"{scope}.packages.json").read_bytes())
            self.assertEqual(len(json.loads(retained)["packages"]), count)
        bundle = self.output / spec["source"]["bundle"]["path"]
        self.read_descriptor(spec["source"]["bundle"])
        with tarfile.open(bundle) as archive:
            self.assertIn("build/Dockerfile", archive.getnames())
        self.write_json(self.output / "disk.manifest", {"manifest_version": 1, "packages": list(reversed(packages))})
        provenance.emit_base_os(self.repo, self.output, self.evidence, self.source, raw_hash)
        self.assertEqual(self.documents(), (spec, manifest))
        self.assertEqual(boot.read_bytes(), b"unchanged disk")
        provenance.invalidate_on_disk_change(self.output, raw_hash)
        self.assertEqual(self.documents(), (spec, manifest))
        provenance.invalidate_on_disk_change(self.output, "1" * 64)
        self.assertFalse((self.output / provenance.BUILD_SPEC).exists())
        self.assertTrue(bundle.is_file())

    def test_deployable_freezes_prepared_files_scans_and_release_identity(self):
        staging = self.evidence / "inputs"
        project = staging / "project"
        project.mkdir(parents=True)
        metadata = b'{"app_container_image":"example/app:moving"}\r\n'
        (project / "metadata.json").write_bytes(metadata)
        (project / "temenos_app_key").write_text("private")
        (staging / "os.raw").write_bytes(b"approved base disk")
        provenance.capture_prepared_inputs(staging, self.evidence)
        package_root = "c" * 64
        self.write_json(self.output / "pcrs.json", {
            "measurements": {"4": self.pcr4}, "application_root_hash": package_root,
        })
        self.write_json(self.output / "disk.manifest", [{"label": "app", "roothash": package_root}])
        (self.evidence / "app-images.conf").write_text("fixture\n")
        (self.evidence / "syft.yaml").write_text("check-for-app-update: false\n")
        (self.evidence / "syft.sha256").write_text("e" * 64)
        (self.evidence / "syft-image.txt").write_text("registry.example/syft@sha256:" + "f" * 64)
        image_dir = self.evidence / "images/app.tar"
        image_dir.mkdir(parents=True)
        self.write_json(image_dir / "manifest.json", {"schemaVersion": 2})
        config_digest = "sha256:" + "a" * 64
        self.write_json(image_dir / "image.json", {
            "role": "dapp", "archive": "app.tar", "index_digest": None,
            "manifest_digest": "sha256:" + hashlib.sha256((image_dir / "manifest.json").read_bytes()).hexdigest(),
            "config_digest": config_digest,
        })
        (image_dir / "archive.sha256").write_text("d" * 64)
        self.write_json(image_dir / "syft.json", {
            "source": {"type": "image", "metadata": {"imageID": config_digest}},
            "descriptor": {"name": "syft", "version": provenance.SYFT_VERSION},
            "schema": {"version": provenance.SYFT_SCHEMA_VERSION},
            "artifacts": [
                {"name": "openssl", "version": "3.5.0-r1", "type": "apk",
                 "purl": "pkg:apk/alpine/openssl@3.5.0-r1",
                 "locations": [{"path": "/lib/apk/db/installed"}]},
            ],
        })
        release = os_release.canonical({"publication": {"reference": "registry.example/os@sha256:" + "3" * 64}})
        selected = {
            "entry": {"raw_disk_sha256": hashlib.sha256(b"approved base disk").hexdigest(),
                      "release_version": "0.7.0", "attestation_mode": "raw-sev-snp", "pcr4": self.pcr4},
            "manifest": release, "os_key": os_release.digest(release.encode()),
        }
        provenance.emit_deployable_vm(self.repo, self.output, self.evidence, self.source, selected, "4" * 64, "5" * 64)
        spec, manifest = self.documents()
        self.assertIn("private_prepared_inputs_excluded", spec["limitations"])
        self.assertEqual(manifest["measurements"]["application_root_hash"], package_root)
        self.assertNotEqual(manifest["measurements"]["raw_disk_sha256"], manifest["base_os"]["raw_disk_sha256"])
        self.assertEqual(self.read_descriptor(manifest["base_os"]["release_manifest"]), release.encode())
        package = next(row for row in manifest["components"] if row.get("name") == "openssl")
        self.assertEqual(package["version"], "3.5.0-r1")
        bundle = next(row for row in spec["inputs"] if row["input_path"] == "prepared-inputs.tar")
        self.read_descriptor(bundle)
        with tarfile.open(self.output / bundle["path"]) as archive:
            self.assertEqual(archive.getnames(), ["metadata.json"])
            self.assertEqual(archive.extractfile("metadata.json").read(), metadata)
        with self.assertRaisesRegex(ValueError, "differ from the selected OS release"):
            selected["entry"]["raw_disk_sha256"] = "0" * 64
            provenance.emit_deployable_vm(self.repo, self.output, self.evidence, self.source, selected, "4" * 64, "5" * 64)
        self.assertEqual(self.documents(), (spec, manifest))

    def test_wrong_report_image_fails_closed(self):
        self.write_json(self.evidence / "syft.json", {"source": {"type": "image", "metadata": {"imageID": "wrong"}}})
        with self.assertRaisesRegex(ValueError, "Scanner report disagrees"):
            provenance.scan_inventory(self.output, self.evidence, self.evidence,
                                      {"config_digest": "expected"}, {})


if __name__ == "__main__":
    unittest.main()
