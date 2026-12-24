import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "cli/veritee"))
import native_app
import native_network
import native_runtime
from canonical_json import canonical


RECIPE = ROOT / "veritee-os/native"
MAC = "02:00:00:00:00:02"
BINARY = {
    "url": "https://downloads.example.org/app",
    "sha256": "a" * 64,
    "ports": [9000, 9001, 9002],
    "routes": {"/status": 9001},
}


class NativeRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.source = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(native_runtime, "RECIPE", RECIPE))
        self.enterContext(mock.patch.object(native_runtime, "STATE", self.source))
        self.enterContext(mock.patch.object(native_runtime, "PROXY_POLICY_PATH", self.source / "policy"))
        self.metadata = {"app_binary": BINARY, "proxy_allowed_paths": ["/echo"]}
        (self.source / "metadata.json").write_text(canonical(self.metadata))
        self.run_dir = self.source / "run.d"
        self.run_dir.mkdir()
        template = (RECIPE / "Caddyfile.template").read_bytes().replace(
            b"{{ATTESTATION_HOST}}", b"attestation.example.org"
        ).replace(b"{{API_HOST}}", b"app.example.org")
        (self.run_dir / "Caddyfile.template").write_bytes(template)
        (self.run_dir / ".temenos-tls-mode").write_bytes(b"internal\n")
        self.files = native_app.platform_files(RECIPE, BINARY, template)
        for name, data in self.files.items():
            (self.run_dir / name).write_bytes(data)

    def test_guest_compares_the_disk_to_the_os_recipe(self):
        app = self.source / "bin/app"
        app.parent.mkdir()
        app.write_bytes(b"fixture")
        app.chmod(0o555)
        info = app.lstat()
        owner = mock.Mock(st_uid=0, st_mode=info.st_mode, st_size=info.st_size)
        with mock.patch.object(Path, "lstat", return_value=owner):
            self.assertEqual(native_runtime.verified_files(self.source, self.metadata), (self.files, b"internal\n"))
            owner.st_uid = 1000
            with self.assertRaisesRegex(ValueError, "executable"):
                native_runtime.verified_files(self.source, self.metadata)
        for name, data in self.files.items():
            with self.subTest(name=name):
                (self.run_dir / name).write_bytes(data + b"\n")
                with self.assertRaisesRegex(ValueError, "recipe mismatch"):
                    native_runtime.verified_files(self.source, self.metadata)
                (self.run_dir / name).write_bytes(data)
        (self.source / "metadata.json").write_text(canonical(self.metadata) + "\n")
        with self.assertRaisesRegex(ValueError, "Non-canonical"):
            native_runtime.verified_files(self.source, self.metadata)

    def test_policy_requires_200_from_the_caddy_network_and_clears_on_exit(self):
        responses = [subprocess.CompletedProcess([], code, stdout=status)
                     for code, status in [(7, "000"), (0, "302"), (0, "503"), (0, "200")]]
        with mock.patch.object(native_network, "caddy_endpoint", return_value=("caddy", MAC)), \
                mock.patch.object(subprocess, "check_output", return_value="1234"), \
                mock.patch.object(subprocess, "run", side_effect=responses) as run, \
                mock.patch.object(native_runtime.time, "sleep") as sleep, \
                mock.patch.object(native_runtime, "install_proxy_policy") as publish:
            native_runtime.service_step("ready")
            publish.assert_called_once_with(self.metadata)
            self.assertEqual(sleep.call_count, 3)
            for call in run.call_args_list:
                self.assertIn("--net=/proc/1234/ns/net", call.args[0])
                self.assertEqual(call.args[0][-1], "http://172.30.255.3:9000/ready")
        native_runtime.PROXY_POLICY_PATH.touch()
        native_runtime.service_step("stop")
        self.assertFalse(native_runtime.PROXY_POLICY_PATH.exists())

    def test_guest_requires_unit_to_match_measured_environment_aliases(self):
        binary = {**BINARY, "env_aliases": {"SERVER_CACHE": "XDG_CACHE_HOME"}}
        metadata = {**self.metadata, "app_binary": binary}
        (self.source / "metadata.json").write_text(canonical(metadata))
        with self.assertRaisesRegex(ValueError, "recipe mismatch: veritee-app.service"):
            native_runtime.verified_files(self.source, metadata)

    def test_namespace_guard_precedes_any_firewall_write(self):
        for samefile in ([False], [True, True]):
            with self.subTest(samefile=samefile), mock.patch.object(os.path, "samefile", side_effect=samefile), \
                    mock.patch.object(subprocess, "run") as run:
                with self.assertRaisesRegex(RuntimeError, "isolated"):
                    native_network.apply_filters(BINARY, MAC)
                run.assert_not_called()

    def test_only_caddy_and_the_app_proxy_are_permitted(self):
        with mock.patch.object(os.path, "samefile", side_effect=[True, False]), \
                mock.patch.object(subprocess, "run") as run:
            native_network.apply_filters(BINARY, MAC)
        v6, v4 = [call.kwargs["input"] for call in run.call_args_list]
        self.assertNotIn("ACCEPT", v6)
        for chain in ("INPUT", "OUTPUT", "FORWARD"):
            self.assertIn(f":{chain} DROP", v4)
        self.assertIn("-d 172.30.255.1 --dport 18080", v4)
        self.assertNotIn("18081", v4)
        for port in (9000, 9001):
            self.assertIn(f"--mac-source {MAC} -p tcp --dport {port}", v4)
        self.assertNotIn("9002", v4)
