"""Stage the verified native disk and manage its readiness across restarts."""

import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import time

import native_app
import native_network
import startup_secrets
from canonical_json import canonical, read_json
from proxy_policy import PROXY_POLICY_PATH, install_proxy_policy


RECIPE = Path("/opt/measured_setup/native")
STATE = Path("/run/veritee/native")
UNIT = "veritee-app.service"


def verified_files(source, metadata):
    """Regenerate from the OS recipe before loading any project content."""
    binary = native_app.descriptor(metadata)
    if (binary != metadata["app_binary"]
            or canonical(metadata).encode() != (source / "metadata.json").read_bytes()):
        raise ValueError("Non-canonical native metadata")
    config = startup_secrets.parse_config(metadata)
    run = source / "run.d"
    files = native_app.platform_files(RECIPE, binary, (run / "Caddyfile.template").read_bytes(), config)
    for name, expected in files.items():
        if (run / name).read_bytes() != expected:
            raise ValueError(f"Native recipe mismatch: {name}")
    tls = (run / ".temenos-tls-mode").read_bytes()
    if tls not in (b"internal\n", b"azure_vault\n"):
        raise ValueError("Invalid native TLS mode")
    info = (source / "bin/app").lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o555
            or not 0 < info.st_size <= native_app.MAX_BINARY):
        raise ValueError("Invalid native executable on app disk")
    return files, tls


def stage(source, run_dir, metadata, files, tls):
    # Only the OS launcher runs as root. Never copy a project's setup or run script.
    if (Path("/run/systemd/system") / UNIT).exists():
        subprocess.run(["systemctl", "stop", UNIT], check=True)
    STATE.mkdir(parents=True, exist_ok=True)
    if subprocess.check_output(["stat", "-f", "-c", "%T", STATE], text=True).strip() != "tmpfs":
        raise RuntimeError("Native application requires tmpfs")
    root = STATE / "root"
    if root.exists():
        shutil.rmtree(root)
    (root / "bin").mkdir(parents=True)
    for src, dst in ((source / "bin/app", "app"), (RECIPE / "launch", "launch")):
        shutil.copyfile(src, root / "bin" / dst)
        (root / "bin" / dst).chmod(0o555)
    user = pwd.getpwnam("veritee-app")
    params = STATE / "params"
    params.mkdir(mode=0o700, exist_ok=True)
    os.chown(params, user.pw_uid, user.pw_gid)
    (STATE / "metadata.json").write_bytes(canonical(metadata).encode())
    (STATE / UNIT).write_bytes(files[UNIT])

    for archive in ("guest-attestation-image.tar", "caddy-image.tar"):
        subprocess.run(["docker", "load", "--input", source / "container-images" / archive], check=True)
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir()
    (run_dir / ".temenos-tls-mode").write_bytes(tls)
    (run_dir / "docker-compose.yml").write_bytes(files["docker-compose.yml"])
    (run_dir / "Caddyfile.template").write_bytes(files["Caddyfile.native"])
    shutil.copyfile(RECIPE / "main", run_dir / "main")
    (run_dir / "main").chmod(0o700)


def launch(run_dir, metadata, environment):
    config = startup_secrets.parse_config(metadata)
    if config:
        # Keep the existing deployment approval and host-side vault lookup.
        subprocess.run(["/usr/bin/python3", __file__, "secrets"], env=environment, check=True)
    subprocess.run([run_dir / "main"], env={**environment, "COMPOSE_FILE": "docker-compose.yml"}, check=True)
    native_network.create_namespace()
    shutil.copyfile(STATE / UNIT, Path("/run/systemd/system") / UNIT)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "start", UNIT], check=True)


def service_step(action):
    if action == "stop":
        PROXY_POLICY_PATH.unlink(missing_ok=True)
        return
    metadata = read_json((STATE / "metadata.json").read_bytes())
    if action == "secrets":
        startup_secrets.install_for_boot(startup_secrets.parse_config(metadata))
        return
    binary = native_app.descriptor(metadata)
    container, mac = native_network.caddy_endpoint()
    if action == "prepare":
        PROXY_POLICY_PATH.unlink(missing_ok=True)
        native_network.apply_filters(binary, mac)
    elif action == "ready":
        url = f"http://{native_app.APP_IP}:{binary['ports'][0]}/ready"
        # Use the OS curl from Caddy's network namespace. A redirect is not ready.
        while True:
            pid = int(subprocess.check_output(
                ["docker", "inspect", "--format", "{{.State.Pid}}", container], text=True
            ))
            if pid <= 1:
                raise RuntimeError("Caddy is not running")
            result = subprocess.run([
                "nsenter", f"--net=/proc/{pid}/ns/net", "--", "/usr/bin/curl", "--disable",
                "--noproxy", "*", "--max-time", "2", "--silent", "--output", "/dev/null",
                "--write-out", "%{http_code}", url,
            ], timeout=5, stdout=subprocess.PIPE, text=True)
            if result.returncode == 0 and result.stdout == "200":
                install_proxy_policy(metadata)
                return
            time.sleep(1)
    else:
        raise ValueError("Invalid native service step")


if __name__ == "__main__":
    service_step(sys.argv[1])
