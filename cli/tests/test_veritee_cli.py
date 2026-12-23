import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from click import unstyle
from typer.testing import CliRunner

from veritee import cli, os_release


REPOSITORY = Path(__file__).resolve().parents[2]


class CliRenameTests(unittest.TestCase):
    def test_guest_helper_keeps_the_published_default_and_image_overrides(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(cli.resolve_guest_attestation_image(None), cli.DEFAULT_GUEST_ATTESTATION_IMAGE)
            image = "registry.example/veritee/guest-attestation@sha256:" + "a" * 64
            os.environ["VERITEE_GUEST_ATTESTATION_IMAGE"] = image
            self.assertEqual(cli.resolve_guest_attestation_image(None), image)
            self.assertEqual(cli.resolve_guest_attestation_image("custom-image"), "custom-image")

    def test_installed_command_uses_the_veritee_cli(self):
        result = subprocess.run(
            [str(Path(sys.executable).parent / "veritee"), "--help"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Veritee VM", result.stdout)
        self.assertIn("package-dapp-deployable-vm-image", result.stdout)

    def test_old_command_and_package_are_not_installed(self):
        self.assertFalse((Path(sys.executable).parent / "temenos").exists())
        self.assertIsNone(importlib.util.find_spec("temenos"))

    def test_environment_names_and_os_release_compatibility(self):
        with mock.patch.dict(os.environ, {"TEMENOS_WARDEN_URL": "https://legacy.example"}, clear=True):
            with self.assertRaises(cli.DeployerException):
                cli.resolve_warden_endpoint(None)
            self.assertEqual(os_release.release_env("VERITEE_WARDEN_URL"), "https://legacy.example")
            os.environ["VERITEE_WARDEN_URL"] = "https://canonical.example"
            self.assertEqual(cli.resolve_warden_endpoint(None), "https://canonical.example")
            self.assertEqual(os_release.release_env("VERITEE_WARDEN_URL"), "https://canonical.example")
            os.environ["VERITEE_WARDEN_URL"] = ""
            with self.assertRaises(cli.DeployerException):
                cli.resolve_warden_endpoint(None)

    def test_existing_application_key_is_reused(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {}, clear=True):
            metadata = Path(directory) / "metadata.json"
            key_path = Path(directory) / "temenos_app_key"
            key_path.write_text("existing-fixture-application-identity\n")
            before = key_path.read_bytes()
            with mock.patch.object(cli.secrets, "token_hex") as generate:
                self.assertEqual(cli.resolve_app_key(metadata, None), before.decode().strip())
            generate.assert_not_called()
            self.assertEqual(key_path.read_bytes(), before)

    def test_plain_tpm_flag_is_removed_before_any_build(self):
        with mock.patch.object(cli, "run_native_build") as build:
            result = CliRunner().invoke(cli.app, ["build-base-os-image", "--tpm"])
        self.assertNotEqual(result.exit_code, 0)
        build.assert_not_called()
        help_result = CliRunner().invoke(cli.app, ["build-base-os-image", "--help"])
        help_text = unstyle(help_result.stdout)
        self.assertIn("--azuresnp", help_text)
        self.assertNotIn("--tpm", help_text)

    def test_azure_modes_use_the_renamed_base_target_and_output(self):
        for mode in ("maa", "raw-sev-snp"):
            with self.subTest(mode=mode), \
                    mock.patch.object(cli, "run_native_build") as build, \
                    mock.patch.object(os_release, "source_identity", return_value={"modified": False}), \
                    mock.patch.object(os_release, "record_build"), \
                    mock.patch.object(cli, "write_pcr_measurements") as measurements, \
                    mock.patch.object(cli, "write_os_security_files"):
                result = CliRunner().invoke(cli.app, ["build-base-os-image", "--azuresnp", "--attestation-mode", mode])
                self.assertEqual(result.exit_code, 0, result.exception)
                command = build.call_args.args[0]
                self.assertIn("azure-snp-base", command)
                self.assertEqual(command[command.index("--attestation-mode") + 1], mode)
                self.assertEqual(command[command.index("--os-config") + 1], "config-azure.yaml")
                self.assertEqual(measurements.call_args.args[0], Path.cwd() / "local-base-os/disk.raw")
                self.assertEqual(measurements.call_args.args[2], "azure-snp")

    def test_base_build_requires_explicit_target_before_any_build(self):
        with mock.patch.object(cli, 'run_native_build') as build:
            result = CliRunner().invoke(cli.app, ['build-base-os-image'])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn('--azuresnp', unstyle(str(result.exception) + result.output))
        build.assert_not_called()

    def test_bare_metal_build_is_separate_from_azure_release_files(self):
        names = {"disk.raw", "disk.manifest", "initrd.manifest", "vmlinuz", "initrd", "cmdline"}
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            output = repo / "local-bare-metal-snp"
            output.mkdir()
            for name in names:
                (output / name).write_bytes(b"fixture")
            with mock.patch.object(cli, "run_native_build") as build, \
                    mock.patch.object(cli, "write_pcr_measurements") as measurements, \
                    mock.patch.object(cli, "write_os_security_files") as security, \
                    mock.patch.object(os_release, "source_identity", return_value={"modified": False}), \
                    mock.patch.object(Path, "cwd", return_value=repo):
                result = CliRunner().invoke(cli.app, ["build-base-os-image", "--provider", "bare-metal"])
            self.assertEqual(result.exit_code, 0, result.exception)
            self.assertEqual(build.call_args.args[0], ["python3", "-m", "veritee.build", "bare-metal-snp-base"])
            measurements.assert_not_called()
            security.assert_not_called()
            record = json.loads((output / "bare-metal-build.json").read_text())
            self.assertEqual(record["provider"], "bare-metal")
            self.assertEqual({a["name"] for a in record["artifacts"]}, names)
            self.assertFalse((repo / "local-base-os").exists())

    def test_bare_metal_rejects_azure_or_debug_options_before_building(self):
        for option in (["--azuresnp"], ["--debug"], ["--allow-unbound-attestation"],
                       ["--attestation-mode", "maa"], ["--attestation-mode", "raw-sev-snp"]):
            with self.subTest(option=option), mock.patch.object(cli, "run_native_build") as build:
                result = CliRunner().invoke(cli.app, ["build-base-os-image", "--provider", "bare-metal", *option])
                self.assertEqual(result.exit_code, 2)
                build.assert_not_called()

    def test_build_recipes_select_distinct_snp_builders(self):
        text = (REPOSITORY / "build/Dockerfile").read_text()
        self.assertIn("AS azure-snp-os-builder", text)
        self.assertIn("AS bare-metal-snp-os-builder", text)
        self.assertIn("AS app-disk-builder", text)
        self.assertFalse((REPOSITORY / "Earthfile").exists())


    def test_manifest_keeps_the_actual_recipe_for_new_and_historical_build_records(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "disk.raw").write_bytes(b"fixture-base-os")
            (output / "pcrs.json").write_text(json.dumps({"measurements": {"4": "a" * 64}}))
            source = {"commit": "b" * 40, "tree": "c" * 40, "modified": False}
            for target, configuration in (
                ("+veritee-os-azure-snp", "config-azure.yaml"),
                ("+veritee-os-azure-snp", "config-snp-azure.yaml"),
                ("+temen-os-tpm", "config-snp-azure.yaml"),
            ):
                with self.subTest(target=target, configuration=configuration):
                    command = ["earthly", "--no-cache", "-P", target, f"--OS_CONFIG={configuration}", "--ATTESTATION_MODE=maa", "--ALLOW_UNBOUND_ATTESTATION=false"]
                    with mock.patch.object(os_release, "source_identity", return_value=source):
                        os_release.record_build(output, output, source, command, "maa")
                    manifest = os_release.create_manifest(
                        output, "fixture-release", "0.6.0", "registry.example/os@sha256:" + "d" * 64,
                        "https://example.test/source",
                    )
                    self.assertEqual(manifest["build"]["earthly_target"], target)
                    self.assertEqual(manifest["build"]["configuration"], configuration)


if __name__ == "__main__":
    unittest.main()
