from contextlib import nullcontext
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "cli/veritee"))
import main as measured_setup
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

    def test_native_launch_follows_boot_check_and_app_disk_measurement(self):
        root = bytes(range(32))
        zero = bytes(32)
        calls = mock.Mock()
        calls.read_pcr.side_effect = [zero, zero, measured_setup.expected_setup_pcr(root)]
        disk = mock.Mock()
        disk.root_hash.return_value = root
        disk.mounted.return_value = nullcontext(self.source)
        with mock.patch.multiple(
            measured_setup,
            EFI_VARIABLES_DIR=self.source,
            ROOT_HASH_FILE=self.source / "root_hash",
            PROXY_POLICY_PATH=self.source / "policy",
            AppDisk=mock.Mock(return_value=disk),
            read_pcr=calls.read_pcr,
            tpm_extend_pcr=calls.extend,
            stage_application=mock.Mock(return_value=(self.metadata, None)),
        ), mock.patch.object(Path, "is_mount", return_value=True), \
                mock.patch.object(native_runtime, "launch", calls.launch):
            measured_setup.main()
        self.assertEqual(calls.mock_calls, [
            mock.call.read_pcr(12),
            mock.call.read_pcr(15),
            mock.call.extend(15, root),
            mock.call.extend(15, zero),
            mock.call.read_pcr(15),
            mock.call.launch(measured_setup.RUN_DIR, self.metadata, mock.ANY),
        ])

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
                self.assertIn("--noproxy", call.args[0])
                self.assertNotIn("--location", call.args[0])
                self.assertEqual(call.args[0][-1], "http://172.30.255.3:9000/health")
        native_runtime.PROXY_POLICY_PATH.touch()
        native_runtime.service_step("stop")
        self.assertFalse(native_runtime.PROXY_POLICY_PATH.exists())

    def test_cache_is_mounted_once_and_rechecked_on_restart(self):
        cache = self.source / "cache"
        user = mock.Mock(pw_uid=os.getuid(), pw_gid=os.getgid())
        flags = os.ST_NOEXEC | os.ST_NOSUID | os.ST_NODEV
        fs = mock.Mock(f_blocks=262144, f_frsize=4096, f_flag=flags)
        with mock.patch.object(native_runtime.pwd, "getpwnam", return_value=user), \
                mock.patch.object(Path, "is_mount", side_effect=[False, True, True, True]), \
                mock.patch.object(subprocess, "run") as mount, \
                mock.patch.object(subprocess, "check_output", return_value="tmpfs\n"), \
                mock.patch.object(os, "statvfs", return_value=fs) as inspect:
            native_runtime.mount_cache()
            (cache / "data").write_bytes(b"warm")
            native_runtime.mount_cache()
            mount.assert_called_once_with([
                "mount", "-t", "tmpfs", "-o",
                f"size=1024M,nodev,nosuid,noexec,mode=0700,uid={user.pw_uid},gid={user.pw_gid}",
                "tmpfs", cache,
            ], check=True)
            self.assertEqual(inspect.call_count, 2)
            self.assertEqual((cache / "data").read_bytes(), b"warm")

    def test_bad_cache_prevents_start_and_clears_stale_policy(self):
        cache = self.source / "cache"
        cache.mkdir(mode=0o700)
        user = mock.Mock(pw_uid=os.getuid(), pw_gid=os.getgid())
        flags = os.ST_NOEXEC | os.ST_NOSUID | os.ST_NODEV
        with mock.patch.object(native_network, "caddy_endpoint", return_value=("caddy", MAC)), \
                mock.patch.object(native_network, "apply_filters") as filters, \
                mock.patch.object(native_runtime.pwd, "getpwnam", return_value=user), \
                mock.patch.object(Path, "is_mount") as mounted, \
                mock.patch.object(subprocess, "check_output") as fs_type, \
                mock.patch.object(os, "statvfs") as inspect:
            for present, fstype, blocks, opts, mode in [
                (False, "tmpfs", 262144, flags, 0o700),
                (True, "ext4", 262144, flags, 0o700),
                (True, "tmpfs", 65536, flags, 0o700),
                (True, "tmpfs", 131072, flags, 0o700),
                (True, "tmpfs", 262144, flags & ~os.ST_NOEXEC, 0o700),
                (True, "tmpfs", 262144, flags | os.ST_RDONLY, 0o700),
                (True, "tmpfs", 262144, flags, 0o755),
            ]:
                with self.subTest(present=present, fstype=fstype, blocks=blocks, opts=opts, mode=mode):
                    mounted.return_value = present
                    fs_type.return_value = fstype
                    inspect.return_value = mock.Mock(f_blocks=blocks, f_frsize=4096, f_flag=opts)
                    cache.chmod(mode)
                    native_runtime.PROXY_POLICY_PATH.touch()
                    with self.assertRaises(RuntimeError):
                        native_runtime.service_step("prepare")
                    self.assertFalse(native_runtime.PROXY_POLICY_PATH.exists())
            filters.assert_not_called()

    def test_stage_creates_only_the_root_skeleton_and_executables(self):
        (self.source / "bin").mkdir()
        (self.source / "bin/app").write_bytes(b"fixture")
        root = self.source / "root"
        root.mkdir()
        (root / "obsolete").touch()
        run = self.source / "runtime"
        original_copy = shutil.copyfile
        def stage_copy(src, dst):
            if src == RECIPE / "launch":
                Path(dst).write_bytes(b"launcher fixture")
            elif src == RECIPE / "main":
                Path(dst).write_bytes(b"#!/bin/sh\n")
            else:
                original_copy(src, dst)
        with mock.patch.object(native_runtime, "require_tmpfs"), \
                mock.patch.object(native_runtime, "mount_cache"), \
                mock.patch.object(subprocess, "run"), \
                mock.patch.object(shutil, "copyfile", side_effect=stage_copy):
            native_runtime.stage(self.source, run, self.metadata, self.files, b"internal\n")
        self.assertFalse((root / "obsolete").exists())
        for name in native_runtime.ROOT_DIRECTORIES:
            self.assertTrue((root / name).is_dir(), name)
            self.assertEqual((root / name).stat().st_mode & 0o7777,
                             0o1777 if name in ("tmp", "var/tmp") else 0o755)
        self.assertEqual({p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()},
                         {"bin/app", "bin/launch"})
        self.assertFalse((root / "run/secrets").exists())
        self.assertFalse((root / "var/cache/app").exists())

    def test_unit_explicitly_mounts_api_filesystems_and_binds(self):
        unit = self.files["veritee-app.service"].decode()
        for directive in ("MountAPIVFS=yes", "PrivateDevices=yes", "PrivateTmp=yes",
                          "BindLogSockets=no", "ReadWritePaths=+/var/cache/app",
                          "BindReadOnlyPaths=/etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt"):
            self.assertIn(directive, unit)
        self.assertNotIn("BindReadOnlyPaths=-", unit)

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

    def test_bridge_requires_the_reserved_app_address_and_expected_gateway(self):
        config = {"Subnet": "172.30.255.0/24", "Gateway": "172.30.255.1",
                  "AuxiliaryAddresses": {"veritee-app": "172.30.255.3"}}
        network = {
            "Driver": "bridge", "Internal": True,
            "Options": {"com.docker.network.bridge.name": "br-vt-native"},
            "Containers": {"id": {"IPv4Address": "172.30.255.2/24", "MacAddress": MAC}},
            "IPAM": {"Config": [config]},
        }
        with mock.patch.object(subprocess, "check_output", side_effect=[json.dumps([network]), "caddy\n"]):
            self.assertEqual(native_network.caddy_endpoint(), ("id", MAC))
        for change in ({"Gateway": "172.30.255.4"}, {"Subnet": "172.30.255.0/25"},
                       {"AuxiliaryAddresses": {}}):
            network["IPAM"]["Config"] = [{**config, **change}]
            with self.subTest(change=change), mock.patch.object(
                    subprocess, "check_output", return_value=json.dumps([network])):
                with self.assertRaisesRegex(RuntimeError, "address allocation"):
                    native_network.caddy_endpoint()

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
