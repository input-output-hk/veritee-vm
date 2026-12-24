import argparse
import os
import json
import subprocess
import hashlib
import shutil
import socket
import sys
import time
from pathlib import Path

from app_disk import AppDisk
from egress import install_from_metadata, policy_from_metadata, validate_compose_file
from proxy_policy import (
    APP_PROXY_GATEWAY, APP_PROXY_PORT, PROXY_POLICY_PATH, install_proxy_policy, validate_proxy_allowed_paths,
)

SHA256_DIGEST_SIZE = hashlib.sha256().digest_size
ZERO_DIGEST = bytes(SHA256_DIGEST_SIZE)
BOOT_OPTIONS_PCR = 12
BOOT_OPTIONS_REJECTED = os.EX_CONFIG
PCR_INDEX = 15
EFI_VARIABLES_DIR = Path("/sys/firmware/efi/efivars")
SYSTEMD_OPTIONS_VARIABLE = "SystemdOptions-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
ALLOW_PCR15_FAILURE_ENV = "TEMENOS_ALLOW_PCR15_FAILURE"
ROOT_HASH_FILE = Path("/root/application_disk_root_hash")
RUN_DIR = Path("/root/run.d")
HOST_APP_PROXY_URL = f"http://127.0.0.1:{APP_PROXY_PORT}"
PLATFORM_PROXY_URL = "http://127.0.0.1:18081"
APP_PROXY_SUBNET = "172.30.255.0/24"
PROXY_SERVICES = (
    ("temenos-egress-proxy@app.service", "127.0.0.1", APP_PROXY_PORT),
    ("temenos-egress-proxy@platform.service", "127.0.0.1", 18081),
)
BASE_NO_PROXY_HOSTS = {
    "127.0.0.1",
    "168.63.129.16",
    "169.254.169.254",
    "::1",
    "attestation",
    "localhost",
}


def warn(message: str) -> None:
    print(f"WARNING: {message}", file=sys.stderr)


def simulate_tpm_extend(current_pcr: bytes, digest: bytes) -> bytes:
    if len(current_pcr) != SHA256_DIGEST_SIZE:
        raise ValueError(
            f"Invalid PCR length. Expected {SHA256_DIGEST_SIZE} bytes."
        )
    if len(digest) != SHA256_DIGEST_SIZE:
        raise ValueError(
            f"Invalid digest length. Expected {SHA256_DIGEST_SIZE} bytes."
        )

    return hashlib.sha256(current_pcr + digest).digest()


def expected_setup_pcr(hash_value: bytes) -> bytes:
    pcr = ZERO_DIGEST
    pcr = simulate_tpm_extend(pcr, hash_value)
    pcr = simulate_tpm_extend(pcr, ZERO_DIGEST)
    return pcr


def read_pcr(pcr_index: int) -> bytes:
    value = subprocess.check_output(
        ["tpm2_pcrread", "--quiet", "--output", "/dev/stdout", "--pcrs_format", "values", f"sha256:{pcr_index}"]
    )
    if len(value) != SHA256_DIGEST_SIZE:
        raise ValueError(f"SHA-256 PCR {pcr_index} returned {len(value)} bytes, expected {SHA256_DIGEST_SIZE}")
    return value


class BootOptionsRejected(RuntimeError):
    """The measured boot state prevents this guest from starting the DApp."""


def require_clean_boot_options() -> None:
    if not EFI_VARIABLES_DIR.is_mount():
        raise RuntimeError("Cannot check EFI boot options without mounted efivarfs")

    try:
        (EFI_VARIABLES_DIR / SYSTEMD_OPTIONS_VARIABLE).lstat()
    except FileNotFoundError:
        pass
    else:
        raise BootOptionsRejected("SystemdOptions EFI variable is present. Refusing to start the DApp.")

    # The Azure UKI measures external kernel command-line options into PCR 12.
    current_pcr = read_pcr(BOOT_OPTIONS_PCR)
    if current_pcr != ZERO_DIGEST:
        raise BootOptionsRejected(
            "SHA-256 PCR 12 has an unexpected value. Refusing to start the DApp. "
            f"current={current_pcr.hex()} expected_initial={ZERO_DIGEST.hex()}"
        )
    print("SHA-256 PCR 12 is at its reset value")


def tpm_extend_pcr(pcr_index: int, hash: bytes) -> None:
    """
    Extend PCR pcr_index from SHA256 bank with a hash

    >>> hex_hash_value = (
    ...      bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    ... )
    >>> pcr_index = 15
    >>> tpm_extend_pcr(pcr_index, hex_hash_value)
    """
    if not isinstance(hash, bytes):
        raise TypeError("Expected hash to be of type bytes.")
    
    if len(hash) != SHA256_DIGEST_SIZE:
        raise ValueError(f"Invalid hash length. Expected {SHA256_DIGEST_SIZE} bytes for a SHA256 hash.")
    
    hex_hash_value = hash.hex()
    subprocess.run(
        ["tpm2_pcrextend", f"{pcr_index}:sha256={hex_hash_value}"], check=True
    )


def ensure_setup_pcr_extended_once(pcr_index: int, hash_value: bytes) -> bool:
    expected_pcr = expected_setup_pcr(hash_value)
    try:
        current_pcr = read_pcr(pcr_index)
    except Exception as error:
        warn(f"could not read PCR {pcr_index}: {error}")
        return False

    if current_pcr == expected_pcr:
        print(
            f"PCR {pcr_index} already contains the measured setup extension; "
            "skipping duplicate extension"
        )
        return True

    if current_pcr != ZERO_DIGEST:
        warn(
            f"PCR {pcr_index} already has an unexpected value; refusing to modify it. "
            f"current={current_pcr.hex()} expected_initial={ZERO_DIGEST.hex()} "
            f"expected_after_setup={expected_pcr.hex()}"
        )
        return False

    try:
        tpm_extend_pcr(pcr_index, hash_value)
        tpm_extend_pcr(pcr_index, ZERO_DIGEST)
    except Exception as error:
        warn(f"failed to extend PCR {pcr_index}: {error}")
        return False

    try:
        actual_pcr = read_pcr(pcr_index)
    except Exception as error:
        warn(f"could not verify PCR {pcr_index} after extension: {error}")
        return False
    if actual_pcr != expected_pcr:
        warn(
            f"PCR {pcr_index} setup extension mismatch after extend. "
            f"expected={expected_pcr.hex()} got={actual_pcr.hex()}."
        )
        return False

    return True


def require_setup_pcr_extended(pcr_index: int, hash_value: bytes) -> None:
    if ensure_setup_pcr_extended_once(pcr_index, hash_value):
        return

    if os.environ.get(ALLOW_PCR15_FAILURE_ENV) == "1":
        warn(
            f"PCR {pcr_index} setup failed; continuing because "
            f"{ALLOW_PCR15_FAILURE_ENV} is enabled"
        )
        return

    raise RuntimeError(
        f"PCR {pcr_index} setup failed; refusing to start the DApp without "
        "the expected measured state"
    )


def wait_for_tcp_listener(host: str, port: int, timeout_seconds: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"egress proxy did not listen on {host}:{port}")


def start_egress_proxies() -> None:
    for service, _, _ in PROXY_SERVICES:
        subprocess.check_call(["systemctl", "restart", service])
    for _, host, port in PROXY_SERVICES:
        wait_for_tcp_listener(host, port)


def compose_no_proxy(service_names: set[str]) -> str:
    return ",".join(sorted(BASE_NO_PROXY_HOSTS | service_names))


def write_compose_egress_override(
    run_dir: Path,
    service_names: set[str],
) -> Path:
    output = run_dir / "docker-compose.temenos-egress.yml"
    no_proxy = compose_no_proxy(service_names)
    output.write_text(
        f"""services:
  app:
    environment:
      HTTP_PROXY: http://egress-proxy:{APP_PROXY_PORT}
      HTTPS_PROXY: http://egress-proxy:{APP_PROXY_PORT}
      http_proxy: http://egress-proxy:{APP_PROXY_PORT}
      https_proxy: http://egress-proxy:{APP_PROXY_PORT}
      NO_PROXY: "{no_proxy}"
      no_proxy: "{no_proxy}"
    extra_hosts:
      - "egress-proxy:{APP_PROXY_GATEWAY}"

networks:
  constrained-app:
    ipam:
      config:
        - subnet: {APP_PROXY_SUBNET}
          gateway: {APP_PROXY_GATEWAY}
"""
    )
    os.chmod(output, 0o600)
    return output


def proxy_environment(proxy_url: str) -> dict[str, str]:
    environment = os.environ.copy()
    environment.update(
        {
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "http_proxy": proxy_url,
            "https_proxy": proxy_url,
            "NO_PROXY": "127.0.0.1,localhost,::1,169.254.169.254,168.63.129.16",
            "no_proxy": "127.0.0.1,localhost,::1,169.254.169.254,168.63.129.16",
        }
    )
    return environment

def stage_application(source: Path) -> tuple[dict, Path | None]:
    metadata_path = source / "metadata.json"
    metadata = json.loads(metadata_path.read_text())
    validate_proxy_allowed_paths(metadata)
    policy_preview = policy_from_metadata(metadata)
    if "app_binary" in metadata:
        import native_runtime
        files, tls = native_runtime.verified_files(source, metadata)
    else:
        compose_services = validate_compose_file(
            source / "run.d/docker-compose.yml",
            allow_warden_host_access=(policy_preview["profile"] == "warden"),
        )
    policy = install_from_metadata(metadata_path)
    print(
        "Installed measured outbound policy "
        f"({len(policy['outbound'])} DApp rule(s), "
        f"{len(policy['platform_outbound'])} platform rule(s))"
    )
    start_egress_proxies()

    if "app_binary" in metadata:
        native_runtime.stage(source, RUN_DIR, metadata, files, tls)
        return metadata, None

    subprocess.check_call(
        [str(source / "setup.d/main")], env=proxy_environment(HOST_APP_PROXY_URL)
    )

    shutil.rmtree(RUN_DIR, ignore_errors=True)
    shutil.copytree(source / "run.d", RUN_DIR)
    return metadata, write_compose_egress_override(RUN_DIR, compose_services)


def main(*, debug: bool = False):
    # /run is cleared on boot; also discard a policy from an earlier setup retry.
    # Attestation can still start for diagnostics when setup fails, with no routes.
    PROXY_POLICY_PATH.unlink(missing_ok=True)
    if not debug:
        require_clean_boot_options()

    disk = AppDisk()
    root = disk.root_hash()
    require_setup_pcr_extended(PCR_INDEX, root)
    ROOT_HASH_FILE.write_text(root.hex(), encoding="ascii")
    with disk.mounted(root) as source:
        metadata, compose_override = stage_application(source)

    run_environment = proxy_environment(PLATFORM_PROXY_URL)
    if compose_override is None:
        import native_runtime
        native_runtime.launch(RUN_DIR, metadata, run_environment)
        return
    run_environment["COMPOSE_FILE"] = (
        f"docker-compose.yml:{compose_override.name}"
    )
    subprocess.check_call(str(RUN_DIR / "main"), env=run_environment)
    install_proxy_policy(metadata, PROXY_POLICY_PATH)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--debug", action="store_true")
    try:
        main(debug=parser.parse_args().debug)
    except BootOptionsRejected as error:
        print(error, file=sys.stderr)
        sys.exit(BOOT_OPTIONS_REJECTED)
