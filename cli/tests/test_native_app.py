import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml
from typer.testing import CliRunner

from veritee import cli, native_app, native_fetch, packaging_validation
from veritee.canonical_json import canonical
from veritee.native_elf import validate_elf
from veritee.os_release_carrier import RegistryRedirect

ROOT = Path(__file__).resolve().parents[2]
RECIPE = ROOT / "veritee-os/native"
URL = "https://downloads.example.org/example-app"
REPO = "example.azurecr.io/examples/native-app"
DIGEST = "1" * 64
BINARY = {"url": URL, "sha256": DIGEST, "ports": [9000, 9001], "routes": {"/status": 9001}}
PROJECT = {"name": "Example App", "description": "Native test",
           "base_os_image": "example.azurecr.io/os@sha256:" + DIGEST,
           "app_binary": BINARY, "proxy_allowed_paths": ["/echo"],
           "outbound": [{"host": "api.example.org", "ports": [443]}]}
CADDY = (RECIPE / "Caddyfile.template").read_bytes().replace(
    b"{{ATTESTATION_HOST}}", b"attestation.app.example.org").replace(b"{{API_HOST}}", b"app.example.org")


class Response(io.BytesIO):
    headers = {}
    status = 200


class NativeAppTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = self.root / "project"
        (self.app / "run.d").mkdir(parents=True)
        self.meta = self.app / "metadata.json"
        self.meta.write_text(json.dumps(PROJECT))
        self.caddy = self.app / "run.d/Caddyfile.template"
        self.caddy.write_bytes(CADDY)

    def validate(self, tls_mode="internal", vault=None):
        return cli.validate_dapp_packaging(
            self.app, cli.load_app_source_metadata(self.app), tls_mode=tls_mode,
            tls_keyvault_name=vault, guest_image=cli.DEFAULT_GUEST_ATTESTATION_IMAGE,
        )

    def test_registration_vectors_match_the_warden(self):
        fixture = json.loads((ROOT / "cli/tests/fixtures/native_registration.json").read_bytes())
        self.assertEqual(canonical(fixture["metadata"]), fixture["canonical_metadata"])
        self.assertEqual(native_app.descriptor(fixture["metadata"]), fixture["metadata"]["app_binary"])
        actual = hashlib.sha256(canonical(fixture["id_source"]).encode()).hexdigest().upper()
        self.assertEqual(actual, fixture["registration_id"])
        docker = {key: value for key, value in fixture["id_source"].items() if key != "app_binary"}
        docker["docker_image"] = fixture["docker_image"]
        self.assertEqual(hashlib.sha256(json.dumps(docker, sort_keys=True, ensure_ascii=False,
                         separators=(",", ":")).encode()).hexdigest().upper(), fixture["docker_registration_id"])

    def test_warden_rebuild_rejects_metadata_drift_before_fetch(self):
        validation = self.validate()
        with self.assertRaisesRegex(cli.DeployerException, "unchanged canonical packaged"):
            cli.validate_native_rebuild_inputs(self.app, validation, None, None, True)
        self.meta.write_text(canonical(validation["shipped_metadata"]))
        cli.validate_native_rebuild_inputs(self.app, validation, None, None, True)
        self.meta.write_text(self.meta.read_text() + "\n")
        with self.assertRaisesRegex(cli.DeployerException, "unchanged canonical packaged"):
            cli.validate_native_rebuild_inputs(self.app, validation, None, None, True)

    def test_warden_rebuild_checks_the_server_os_manifest_and_carrier(self):
        validation = self.validate()
        self.meta.write_text(canonical(validation["shipped_metadata"]))
        manifest = self.root / "os-manifest.json"
        manifest.write_text(canonical({"publication": {"reference": PROJECT["base_os_image"]}}))
        with self.assertRaisesRegex(cli.DeployerException, "server-resolved release key"):
            cli.validate_native_rebuild_inputs(self.app, validation, None, manifest, True)
        with mock.patch.object(packaging_validation, "verify_native_recipe") as verify:
            cli.validate_native_rebuild_inputs(self.app, validation, DIGEST, manifest, True)
            self.assertEqual(verify.call_args.args[1], {"os_key": DIGEST, "manifest": manifest.read_text()})
            verify.side_effect = ValueError("different OS recipe")
            with self.assertRaisesRegex(cli.DeployerException, "different OS recipe"):
                cli.validate_native_rebuild_inputs(self.app, validation, DIGEST, manifest, True)
            verify.side_effect = None
            manifest.write_text(canonical({"publication": {"reference": "example.azurecr.io/other@sha256:" + DIGEST}}))
            with self.assertRaisesRegex(cli.DeployerException, "disagrees with base_os_image"):
                cli.validate_native_rebuild_inputs(self.app, validation, DIGEST, manifest, True)

    def test_native_azure_tags_use_only_digests_even_for_long_sources(self):
        long_path = "release/" * 35
        url = f"https://downloads.example.org/{long_path}app"
        artifact = f"{REPO}/{long_path}app@sha256:{DIGEST}"
        for binary, field, label in (
            ({**BINARY, "url": url}, "app_binary_digest", "DApp binary digest"),
            ({"artifact": artifact, "ports": [9000]}, "app_artifact_digest", "DApp artifact digest"),
        ):
            with self.subTest(field=field):
                self.meta.write_text(json.dumps({**PROJECT, "app_binary": binary}))
                self.validate()
                tags = cli.build_deployment_tags(
                    metadata=cli.load_app_metadata(self.meta), application_root_hash=DIGEST,
                    deployment_id="native-test", vm_name="native-vm", created_at="2026-12-29T00:00:00Z",
                    git_sha="a" * 40, tls_mode="internal", tls_keyvault_name=None,
                )
                self.assertEqual(tags["temenos_app_kind"], "native")
                self.assertEqual(tags["temenos_" + field], "sha256:" + DIGEST)
                self.assertNotIn("temenos_app_binary", tags)
                self.assertNotIn("temenos_app_image", tags)
                self.assertNotIn("temenos_app_image_digest", tags)
                self.assertTrue(all(0 < len(value) <= cli.AZURE_TAG_VALUE_MAX_LENGTH for value in tags.values()))
                group = {"name": "native-rg", "tags": tags}
                self.assertEqual(cli.deployment_summary(group)[field], "sha256:" + DIGEST)
                with mock.patch.object(cli.typer, "echo") as echo:
                    cli.print_deployment_details(group)
                output = "\n".join(call.args[0] for call in echo.call_args_list)
                self.assertIn(label, output)
                self.assertIn("sha256:" + DIGEST, output)
                self.assertNotIn("DApp image", output)

    def test_route_matcher_names_are_stable_across_input_order(self):
        routes = {"/z": 9000, "/a": 9001}
        first = native_app.caddy_routes({**BINARY, "routes": routes})
        second = native_app.caddy_routes({**BINARY, "routes": dict(reversed(list(routes.items())))})
        self.assertEqual(first, second)
        self.assertIn(b'@r0 expression `{http.request.orig_uri.path} == "/a"', first)
        self.assertIn(b'@r1 expression `{http.request.orig_uri.path} == "/z"', first)
        self.assertTrue(first.endswith(b"reverse_proxy 172.30.255.3:9000"))

    def test_validate_dapp_offline(self):
        (self.app / "run.d/certs").mkdir()
        (self.app / "run.d/certs/readme.md").write_text("never packaged")
        with mock.patch.object(native_fetch, "fetch") as fetch, mock.patch.object(cli, "run_native_build") as build:
            result = CliRunner().invoke(cli.app, ["validate-dapp", "--app-dir", str(self.app)])
            self.assertEqual(result.exit_code, 0, (result.exception, result.output))
            fetch.assert_not_called()
            build.assert_not_called()
        self.assertIn('"valid": true', result.output)

    def test_invalid_inputs(self):
        for changes in ({"ports": []}, {"ports": [9000, 9000]}, {"ports": [1023]}, {"ports": [65536]},
                        {"ports": [True]}, {"ports": [9000.0]}, {"routes": {"/status": 9000.0}},
                        {"routes": {"/bad": 9002}}, {"routes": {"/*": 9000}}, {"routes": {"/../a": 9000}},
                        {"routes": {"/foo?arg": 9000}}, {"routes": {"/foo\n": 9000}}, {"routes": None},
                        {"url": "http://example.org/app"}, {"url": URL+"?key=private"},
                        {"url": "https://u:p@downloads.example.org/app"}, {"sha256": "a"},
                        {"artifact": REPO + "@sha256:" + DIGEST}, {"extra": "value"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                native_app.descriptor({"app_binary": {**BINARY, **changes}})
        for field in ("app_container_image", "docker_compose", "docker_image", "egress_profile"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                native_app.descriptor({**PROJECT, field: ""})
        self.meta.write_text(self.meta.read_text().replace('"url":', '"url":"duplicate","url":'))
        with self.assertRaisesRegex(cli.DeployerException, "duplicate JSON"):
            self.validate()

    def test_no_project_overrides(self):
        for file in ("run.d/main", "run.d/docker-compose.yml", "app.service"):
            with self.subTest(file=file):
                (self.app / file).touch()
                with self.assertRaisesRegex(cli.DeployerException, "only metadata"):
                    self.validate()
                (self.app / file).unlink()
        (self.app / "setup.d").mkdir()
        with self.assertRaisesRegex(cli.DeployerException, "only metadata"):
            self.validate()
        (self.app / "setup.d").rmdir()
        for changed in (CADDY+b"# comment\n", CADDY.replace(b"{$APP_UPSTREAM}", b"localhost:9000"),
                        CADDY.replace(b"attestation.app.", b"app."), CADDY.replace(b"\n", b"\r\n")):
            self.caddy.write_bytes(changed)
            with self.assertRaisesRegex(cli.DeployerException, "Caddy"):
                self.validate()
        self.caddy.unlink()
        self.caddy.symlink_to(RECIPE / "Caddyfile.template")
        with self.assertRaisesRegex(cli.DeployerException, "symlink"):
            self.validate()

    def test_staged_bytes_replay_without_docker_project(self):
        def fake_fetch(_binary, path, _token):
            path.write_bytes(b"fixture")
        def stage():
            validation = self.validate()
            with mock.patch.object(native_fetch, "fetch", fake_fetch), cli.prepared_native_source(self.app, validation) as (app, _):
                return {p.relative_to(app).as_posix():p.read_bytes() for p in Path(app).rglob("*") if p.is_file()}
        files = stage()
        self.assertEqual(set(files), {"metadata.json", "bin/app", "run.d/docker-compose.yml",
                         "run.d/Caddyfile.template", "run.d/Caddyfile.native", "run.d/veritee-app.service"})
        self.assertEqual(files["run.d/Caddyfile.native"].count(b"172.30.255.3:9001"), 2)
        self.assertIn(b"PORT=9000 PORTS=9000,9001 XDG_CACHE_HOME=/var/cache/app", files["run.d/veritee-app.service"])
        self.assertNotIn(b"{{", files["run.d/veritee-app.service"])
        self.assertEqual(set(yaml.safe_load(files["run.d/docker-compose.yml"])["services"]), {"caddy", "guest-attestation"})
        self.meta.write_bytes(files["metadata.json"])
        self.assertEqual(stage(), files)
        self.meta.write_text(json.dumps(dict(reversed(list(PROJECT.items()))), indent=2))
        self.assertEqual(stage(), files)
        self.assertEqual(canonical(json.loads(files["metadata.json"])).encode(), files["metadata.json"])
        modified = copy.deepcopy(PROJECT)
        modified["app_binary"]["ports"].reverse()
        self.meta.write_text(json.dumps(modified))
        self.assertNotEqual(stage(), files)

    def test_canonical_bytes_after_tls_outbound_and_secret_normalization(self):
        project = copy.deepcopy(PROJECT)
        project["outbound"][0]["ports"] = [8443, 443]
        project["app_binary"].pop("routes")
        project["app_binary"]["env_aliases"] = {}
        project["startup_secrets"] = {
            "provider": "azure_key_vault", "vault_name": "app-data", "secret_names": ["node-token"],
        }
        self.meta.write_text(json.dumps(project, indent=4) + "\n")
        shipped = self.validate("azure_vault", "app-tls")["shipped_metadata"]
        self.assertEqual(shipped["outbound"][0]["ports"], [443, 8443])
        self.assertEqual(shipped["tls_keyvault_name"], "app-tls")
        self.assertTrue({"app-tls.vault.azure.net", "app-data.vault.azure.net"} <=
                        {entry["host"] for entry in shipped["platform_outbound"]})
        self.assertEqual(shipped["app_binary"]["routes"], {})
        self.assertNotIn("env_aliases", shipped["app_binary"])
        packaged = cli.write_app_metadata(self.root, shipped).read_bytes()
        self.assertEqual(packaged, canonical(shipped).encode("utf-8"))
        self.meta.write_bytes(packaged)
        replay = self.validate("azure_vault")
        with mock.patch.object(native_fetch, "fetch"), cli.prepared_native_source(self.app, replay) as (app, _):
            self.assertEqual((Path(app) / "metadata.json").read_bytes(), packaged)

    def test_exact_path_and_network_pins_on_both_listeners(self):
        files = native_app.platform_files(RECIPE, BINARY, CADDY)
        caddy = files["Caddyfile.native"]
        self.assertEqual(caddy.count(b'{http.request.orig_uri.path} == "/status"'), 2)
        self.assertEqual(caddy.count(b'!{http.request.orig_uri}.matches("^[^?]*%")'), 2)
        compose = yaml.safe_load(files["docker-compose.yml"])
        network = compose["networks"]["constrained-app"]
        self.assertTrue(network["internal"])
        self.assertEqual(network["driver_opts"]["com.docker.network.bridge.name"], "br-vt-native")
        self.assertEqual(network["ipam"]["config"], [{
            "subnet": "172.30.255.0/24", "gateway": "172.30.255.1",
            "aux_addresses": {"veritee-app": native_app.APP_IP},
        }])
        caddy_net = compose["services"]["caddy"]["networks"]["constrained-app"]
        self.assertEqual(caddy_net["ipv4_address"], "172.30.255.2")

    def test_generic_environment_matches_the_mounts_and_egress_gateway(self):
        with mock.patch.dict(os.environ, {"HOME": "/host", "HTTP_PROXY": "http://host", "EXTRA": "host"}):
            files = native_app.platform_files(RECIPE, BINARY, CADDY)
        unit = files["veritee-app.service"].decode()
        args = unit.split("ExecStart=/bin/launch ")[1].splitlines()[0].split()
        env = dict(item.split("=", 1) for item in args)
        self.assertEqual(set(env), {
            "PORT", "PORTS", "XDG_CACHE_HOME", "SSL_CERT_FILE",
            "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
        })
        self.assertIn(f"BindPaths=/run/veritee/native/cache:{env['XDG_CACHE_HOME']}\n", unit)
        self.assertIn(f"ReadWritePaths=+{env['XDG_CACHE_HOME']}\n", unit)
        self.assertIn(f"BindReadOnlyPaths={env['SSL_CERT_FILE']}:{env['SSL_CERT_FILE']}\n", unit)
        self.assertIn("RootDirectory=/run/veritee/native/root\n", unit)
        self.assertIn("RootDirectoryStartOnly=yes\n", unit)
        network = yaml.safe_load(files["docker-compose.yml"])["networks"]["constrained-app"]
        gateway = network["ipam"]["config"][0]["gateway"]
        for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            self.assertEqual(env[key], f"http://{gateway}:{native_app.APP_PROXY_PORT}")

    def test_aliases_are_measured_and_replay_in_canonical_order(self):
        aliases = {"SERVER_PORT": "PORT", "SERVER_CACHE": "XDG_CACHE_HOME", "SERVER_PORTS": "PORTS"}
        def render(mapping):
            self.meta.write_text(json.dumps({**PROJECT, "app_binary": {**BINARY, "env_aliases": mapping}}))
            metadata = self.validate()["shipped_metadata"]
            return canonical(metadata), native_app.platform_files(RECIPE, metadata["app_binary"], CADDY)

        measured, files = render(aliases)
        self.assertEqual((measured, files), render(dict(reversed(list(aliases.items())))))
        self.assertEqual(json.loads(measured)["app_binary"]["env_aliases"], aliases)
        unit = files["veritee-app.service"]
        self.assertIn(b" SERVER_PORT=9000 ", unit)
        self.assertIn(b" SERVER_PORTS=9000,9001", unit)
        self.assertIn(b" SERVER_CACHE=/var/cache/app", unit)
        default, default_files = render({})
        self.assertNotIn("env_aliases", json.loads(default)["app_binary"])
        self.assertNotEqual(default_files["veritee-app.service"], unit)

    def test_aliases_cannot_inject_values_or_override_the_platform(self):
        for aliases in (None, [], {"X": ["PORT"]}, {"X": "HTTPS_PROXY"}, {"X": "/host/path"},
                        {"ONE": "PORT", "TWO": "PORT"}, {"X": "OTHER", "OTHER": "PORT"},
                        *({name: "PORT"} for name in ("", "X=1", "X Y", "X\n", "X%p", "X$A", "A"*65,
                            "HTTP_PROXY", "no_proxy", "SSL_CERT_FILE", "PORT", "HOME", "PATH", "LD_PRELOAD"))):
            with self.subTest(aliases=aliases), self.assertRaisesRegex(ValueError, "env_aliases"):
                native_app.descriptor({"app_binary": {**BINARY, "env_aliases": aliases}})

    def test_default_routes_and_approved_secrets(self):
        project = copy.deepcopy(PROJECT)
        project["app_binary"].pop("routes")
        project["startup_secrets"] = {"provider": "azure_key_vault", "vault_name": "app-data", "secret_names": ["node-token"]}
        self.meta.write_text(json.dumps(project))
        normalized = self.validate()["shipped_metadata"]
        self.assertEqual(normalized["app_binary"]["routes"], {})
        self.meta.write_text(json.dumps(normalized))
        self.assertEqual(self.validate()["shipped_metadata"], normalized)
        files = native_app.platform_files(RECIPE, normalized["app_binary"], CADDY, normalized["startup_secrets"])
        self.assertIn(b"BindReadOnlyPaths=/run/veritee/startup-secrets/node-token:/run/secrets/node-token", files["veritee-app.service"])
        self.assertNotIn(b":9001", files["Caddyfile.native"])

    def test_wrong_release_fails_before_download(self):
        with mock.patch.object(cli.os_release, "resolve_selection", return_value={"os_key": DIGEST}), \
                mock.patch.object(cli.os_release, "pull_selected") as pull, mock.patch.object(native_fetch, "fetch") as fetch:
            with self.assertRaisesRegex(cli.DeployerException, "No matching native recipe"):
                cli.package_dapp_deployable_vm_image(app_dir=self.app, tls_mode="internal")
            pull.assert_not_called()
            fetch.assert_not_called()

    def test_native_recipe_matches_recorded_os_tree(self):
        repository = self.root / "source"
        repository.mkdir()
        profile = self.validate()["profile"]
        self.assertEqual(profile["rebuild"]["fixed_files"], {})
        files = profile["rebuild"]["native_files"]
        self.assertIn("veritee-os/native/veritee-app.conf", files)
        for name in files:
            target = repository / name
            target.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(ROOT / name, target)

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=repository, text=True).strip()

        def release_for(tree):
            manifest = canonical({
                "source": {"tree": tree, "modified": False},
                "build": {"dockerfile_sha256": files["build/Dockerfile"]},
            })
            return {"os_key": hashlib.sha256(manifest.encode()).hexdigest(), "manifest": manifest}

        git("init", "-q")
        git("add", ".")
        release = release_for(git("write-tree"))
        (repository / "README.md").write_text("Documentation change")
        git("add", "README.md")
        packaging_validation.verify_native_recipe(repository, release, profile)
        packaging_validation.verify_native_recipe(repository, release_for(git("write-tree")), profile)
        with self.assertRaisesRegex(ValueError, "unavailable"):
            packaging_validation.verify_native_recipe(repository, release_for("a" * 40), profile)
        # A file present only in the approved recipe must not disappear on rebuild.
        (repository / "veritee-os/native/veritee-app.conf").unlink()
        local = packaging_validation.local_profile(repository, cli.DEFAULT_GUEST_ATTESTATION_IMAGE, native=True)
        with self.assertRaisesRegex(ValueError, "recipe file list"):
            packaging_validation.verify_native_recipe(repository, release, local)
        shutil.copyfile(RECIPE / "veritee-app.conf", repository / "veritee-os/native/veritee-app.conf")
        (repository / "veritee-os/native/launch.c").write_text("different launcher")
        local = packaging_validation.local_profile(repository, cli.DEFAULT_GUEST_ATTESTATION_IMAGE, native=True)
        with self.assertRaisesRegex(ValueError, "launch.c"):
            packaging_validation.verify_native_recipe(repository, release, local)

    def test_registration_sends_exact_inputs_without_compose_or_binary(self):
        validation = self.validate()
        metadata = cli.write_app_metadata(self.root, validation["shipped_metadata"])
        selected = {"os_key": DIGEST, "network": "preprod", "registry_address": "f" * 64,
                    "entry": {"release_version": "test"}}
        snapshot = packaging_validation.make_snapshot(
            self.app, metadata.read_bytes(), "internal", cli.DEFAULT_GUEST_ATTESTATION_IMAGE,
            "c" * 64, "d" * 64, selected, validation["profile"],
        )
        (self.root / packaging_validation.SNAPSHOT_FILE).write_text(json.dumps(snapshot))
        (self.root / cli.PCRS_FILE).write_text(json.dumps({
            "application_root_hash": "c" * 64, "measurements": {"4": "d" * 64},
        }))
        (self.root / cli.POLICY_FILE).write_text("{}")
        arguments = ["register-app", "--metadata-path", str(metadata), "--app-dir", str(self.app),
                     "--tls-mode", "internal", "--endpoint", "https://warden.example/dapps/register",
                     "--address", "203.0.113.10", "--no-poll"]
        with mock.patch.object(cli, "resolve_app_key", return_value="fixture"), \
                mock.patch.object(cli, "post_warden_json_response",
                                  return_value=(202, {"job_id": "test", "status_url": "/jobs/test"})) as post:
            result = CliRunner().invoke(cli.app, arguments)
            self.assertEqual(result.exit_code, 0, (result.exception, result.output))
            payload = post.call_args.args[1]
            self.assertEqual(payload["metadata_json"].encode(), metadata.read_bytes())
            self.assertEqual(payload["caddyfile"].encode(), CADDY)
            self.assertEqual(payload["attestation_domain_name"], "attestation.app.example.org")
            self.assertFalse({"app_binary", "docker_compose", "docker_image", "app_container_image"} & payload.keys())
            self.caddy.write_bytes(CADDY + b"\n")
            result = CliRunner().invoke(cli.app, arguments)
            self.assertNotEqual(result.exit_code, 0)
            post.assert_called_once()

    def test_registration_rejects_canonical_json_with_missing_platform_rules(self):
        # This is valid JCS, but packaging would add platform_outbound.
        shipped = self.validate()["shipped_metadata"]
        del shipped["platform_outbound"]
        metadata = cli.write_app_metadata(self.root, shipped)
        snapshot = {"build_recipe": {"rebuild": {"native_files": {"recipe": DIGEST}}},
                    "os_release_version": "test", "os_key": DIGEST}
        with mock.patch.object(packaging_validation, "verify_snapshot", return_value=snapshot), \
                mock.patch.object(cli, "resolve_app_key") as key, \
                mock.patch.object(cli, "post_warden_json_response") as post:
            with self.assertRaisesRegex(cli.DeployerException, "canonical packaged metadata"):
                cli.register_app(metadata_path=metadata, app_dir=self.app, tls_mode="internal",
                                 endpoint="https://warden.example/dapps/register", address="203.0.113.10")
            key.assert_not_called()
            post.assert_not_called()

    def test_native_image_export_only_uses_platform_images(self):
        script = (ROOT / "build/app-disk.sh").read_text()
        loop = script[script.index("declare -A archives"):script.index("if [[ ! -f disk/run.d/main ]]")]
        dest = self.root / "disk/container-images"
        dest.mkdir(parents=True)
        subprocess.run(["bash", "-euo", "pipefail", "-c",
                        'export_image() { echo "$2" > "$3"; }\n'
                        + loop.replace("/src/app-images.conf", str(ROOT / "build/app-images.conf"))],
                       check=True, cwd=self.root, env={"VERITEE_NATIVE_APP": "1", "GUEST_ATTESTATION_IMAGE": "test"})
        self.assertEqual({p.name for p in dest.iterdir()}, {"guest-attestation-image.tar", "caddy-image.tar"})

    def test_cli_build_without_image(self):
        with mock.patch.object(native_fetch, "fetch", lambda binary, path, auth: path.touch()), \
                mock.patch.object(cli, "application_image_pull_auth", return_value=("", "")), \
                mock.patch.object(cli, "warn_if_anonymous_dockerhub_pull"), mock.patch.object(cli, "run_native_build") as build:
            cli.build_app_disk(app_dir=self.app, tls_mode="internal")
            self.assertNotIn("--image", build.call_args.args[0])
            with self.assertRaisesRegex(cli.typer.BadParameter, "Omit --image"):
                cli.build_app_disk(app_dir=self.app, tls_mode="internal", image="image")
            build.assert_called_once()

    def test_warden_command_checks_packaged_inputs_before_artifact_retrieval(self):
        validation = self.validate()
        self.meta.write_text(canonical(validation["shipped_metadata"]))
        manifest = self.root / "manifest.json"
        manifest.write_text(canonical({"publication": {"reference": PROJECT["base_os_image"]}}))
        args = ["build-app-disk", "--app-dir", str(self.app), "--tls-mode", "internal",
                "--require-packaged-metadata", "--os-release-key", DIGEST,
                "--os-release-manifest", str(manifest)]
        with mock.patch.object(packaging_validation, "verify_native_recipe") as verify, \
                mock.patch.object(native_fetch, "fetch", side_effect=lambda binary, path, auth: path.touch()) as fetch, \
                mock.patch.object(cli, "application_image_pull_auth", return_value=("", "")), \
                mock.patch.object(cli, "warn_if_anonymous_dockerhub_pull"), \
                mock.patch.object(cli, "run_native_build") as build:
            result = CliRunner().invoke(cli.app, args)
            self.assertEqual(result.exit_code, 0, (result.exception, result.output))
            verify.assert_called_once()
            fetch.assert_called_once()
            build.assert_called_once()
            self.meta.write_text(self.meta.read_text() + "\n")
            fetch.reset_mock()
            build.reset_mock()
            result = CliRunner().invoke(cli.app, args)
            self.assertNotEqual(result.exit_code, 0)
            fetch.assert_not_called()
            build.assert_not_called()

    @unittest.skipUnless(shutil.which("cc"), "C compiler required")
    def test_real_executables(self):
        exe = self.root / "example"
        def compile_exe(*flags):
            subprocess.run(["cc", *flags, "-x", "c", "-", "-o", str(exe)], check=True,
                           input=b"int main(void) {return 0;}")
        compile_exe()
        with self.assertRaisesRegex(ValueError, "static"):
            validate_elf(exe)
        for link in ("-static", "-static-pie"):
            compile_exe(link)
            validate_elf(exe)
        exe.chmod(0o4755)
        with self.assertRaisesRegex(ValueError, "set-ID"):
            validate_elf(exe)
        exe.chmod(0o755)
        data = bytearray(exe.read_bytes())
        data[18:20] = b"\xb7\x00"
        exe.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "x86-64"):
            validate_elf(exe)
        exe.write_bytes(b"not an executable")
        with self.assertRaisesRegex(ValueError, "size"):
            validate_elf(exe)


class NativeDownloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.file = Path(self.temp.name) / "app"
        self.data = b"content"
        self.sha = hashlib.sha256(self.data).hexdigest()
        self.binary = {**BINARY, "sha256": self.sha}
        self.login = mock.Mock(return_value="test-refresh-token")
        with_data = mock.patch.dict(os.environ, {
            "VERITEE_NATIVE_DOWNLOAD_HOSTS": "downloads.example.org,assets.example.org",
            "VERITEE_NATIVE_ACR_REPOSITORIES": REPO,
        })
        with_data.start()
        self.addCleanup(with_data.stop)
        opener = mock.patch.object(native_fetch, "build_opener")
        self.request = opener.start().return_value.open
        self.addCleanup(opener.stop)

    def test_https_is_anonymous_and_checked(self):
        self.request.side_effect = [RegistryRedirect("https://assets.example.org/file?expires=300"), Response(self.data)]
        with mock.patch.object(native_fetch, "validate_elf") as check:
            native_fetch.fetch(self.binary, self.file, self.login)
        check.assert_called_once_with(self.file)
        self.login.assert_not_called()
        self.assertEqual(self.file.read_bytes(), self.data)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o555)
        for call in self.request.call_args_list:
            self.assertNotIn("Authorization", call.args[0].headers)

    def test_unapproved_hosts_and_redirects(self):
        for url in ("https://other.example.org/app", "http://downloads.example.org/file",
                    "https://127.0.0.1/app", "https://user@assets.example.org/file"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                native_fetch.fetch({**self.binary, "url": url}, self.file, self.login)
            self.file.unlink(missing_ok=True)
        self.request.assert_not_called()
        self.request.side_effect = RegistryRedirect("https://other.example.org/app")
        with self.assertRaisesRegex(ValueError, "redirect"):
            native_fetch.fetch(self.binary, self.file, self.login)
        self.request.assert_called_once()
        self.login.assert_not_called()

    def test_mismatch_and_stream_cap(self):
        self.request.return_value = Response(b"wrong")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            native_fetch.fetch(self.binary, self.file, self.login)
        self.request.return_value = Response(b"x" * 10)
        with self.assertRaisesRegex(ValueError, "limit"):
            native_fetch.Download().read(URL, io.BytesIO(), 9)

    def test_acr_checks_manifest_and_layer_and_strips_credentials(self):
        manifest = {
            "schemaVersion": 2, "mediaType": native_fetch.OCI_MANIFEST, "artifactType": native_fetch.ARTIFACT,
            "config": {"mediaType": native_fetch.EMPTY_CONFIG, "size": 2, "digest": "sha256:" + hashlib.sha256(b"{}").hexdigest()},
            "layers": [{"size": len(self.data), "digest": "sha256:" + self.sha, "mediaType": "application/octet-stream"}],
        }
        pin = json.dumps(manifest).encode()
        binary = {"artifact": REPO + "@sha256:" + hashlib.sha256(pin).hexdigest(), "ports": [9000]}
        native_app.descriptor({"app_binary": binary})
        self.request.side_effect = [Response(b'{"access_token":"test-pull-token"}'), Response(pin),
                                    RegistryRedirect("https://data123.blob.core.windows.net/blob"), Response(self.data)]
        with mock.patch.dict(os.environ, {"VERITEE_NATIVE_DOWNLOAD_HOSTS": "data123.blob.core.windows.net"}), \
                mock.patch.object(native_fetch, "validate_elf"):
            native_fetch.fetch(binary, self.file, self.login)
        self.login.assert_called_once_with("example")
        auth, index, blob, target = [c.args[0] for c in self.request.call_args_list]
        self.assertEqual(auth.full_url, "https://example.azurecr.io/oauth2/token")
        self.assertIn(b"repository%3Aexamples%2Fnative-app%3Apull", auth.data)
        self.assertIn("/manifests/sha256:", index.full_url)
        self.assertEqual(blob.headers["Authorization"], "Bearer test-pull-token")
        self.assertNotIn("Authorization", target.headers)
        for change in ({"layers": []}, {"layers": manifest["layers"]*2}, {"config": {}},
                       {"layers": [{**manifest["layers"][0], "urls": ["https://other.example.org"]}]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                native_fetch._layer({**manifest, **change})

    def test_unapproved_registry_fails_before_login(self):
        with self.assertRaisesRegex(ValueError, "REPOSITORIES"):
            native_fetch.fetch({"artifact": "other.azurecr.io/example@sha256:" + DIGEST}, self.file, self.login)
        self.request.assert_not_called()
        self.login.assert_not_called()
