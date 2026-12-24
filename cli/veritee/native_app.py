"""Native application inputs and deterministic files shared with measured setup."""

from pathlib import Path
import re
from urllib.parse import urlsplit


if __package__:
    from .proxy_policy import validate_proxy_allowed_paths
else:  # Measured setup installs the same two modules side by side.
    from proxy_policy import validate_proxy_allowed_paths


APP_IP = "172.30.255.3"
DIGEST = r"[0-9a-f]{64}"
ACR_REPOSITORY = r"[a-z0-9]{5,50}\.azurecr\.io(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+"
MAX_BINARY = 256 * 1024 * 1024
HOST_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOST = re.compile(rf"{HOST_LABEL}(?:\.{HOST_LABEL})+")


def https_host(url, *, redirect=False):
    if (not isinstance(url, str) or not url.isascii() or not url.isprintable()
            or any(c in url for c in (" ", "\\", "#")) or ("?" in url and not redirect)):
        raise ValueError("Expected a stable public HTTPS URL")
    target = urlsplit(url)
    if (target.scheme != "https" or not HOST.fullmatch(target.netloc)
            or len(target.netloc) > 253 or not target.path.startswith("/")):
        raise ValueError("Expected an HTTPS URL with a hostname and no credentials or port")
    return target.hostname


def descriptor(metadata):
    if {"app_container_image", "docker_image", "docker_compose"} & metadata.keys():
        raise ValueError("app_binary cannot be combined with a Docker image or Compose")
    if "egress_profile" in metadata:
        raise ValueError("Native apps require an explicit outbound allowlist")
    binary = metadata.get("app_binary")
    if not isinstance(binary, dict):
        raise ValueError("app_binary must be an object")
    source = binary.keys() - {"ports", "routes"}
    if source == {"url", "sha256"}:
        https_host(binary["url"])
        if not isinstance(binary["sha256"], str) or not re.fullmatch(DIGEST, binary["sha256"]):
            raise ValueError("app_binary.sha256 must be 64 lowercase hex characters")
    elif source == {"artifact"}:
        if not isinstance(binary["artifact"], str) or not re.fullmatch(
            rf"{ACR_REPOSITORY}@sha256:{DIGEST}", binary["artifact"]
        ):
            raise ValueError("app_binary.artifact must pin an ACR repository by manifest digest")
    else:
        raise ValueError("Specify only artifact or url and sha256 in app_binary, with ports and optional routes")

    ports = binary.get("ports")
    if (not isinstance(ports, list) or not ports
            or any(type(p) is not int or not 1024 <= p <= 65535 for p in ports)
            or len(ports) != len(set(ports))):
        raise ValueError("app_binary.ports must contain distinct integers from 1024 to 65535")
    routes = binary.get("routes", {})
    if not isinstance(routes, dict):
        raise ValueError("app_binary.routes must be a path-to-port object")
    validate_proxy_allowed_paths({"proxy_allowed_paths": list(routes)})
    for path, target in routes.items():
        if not re.fullmatch(r"/[A-Za-z0-9/._~-]*", path):
            raise ValueError("Native routes must be literal paths")
        if type(target) is not int or target not in ports:
            raise ValueError("Native route must select a declared port")
    return {**binary, "routes": routes}


def validate_caddy(template, supplied):
    # Compare bytes after substituting just the two DNS names. Never interpret
    # a project's Caddy directives or use them to generate the routing rules.
    hosts = re.findall(rb"^([a-zA-Z0-9.-]+) \{$", supplied, re.MULTILINE)
    if len(hosts) != 2 or hosts[0].lower() == hosts[1].lower():
        raise ValueError("Native Caddyfile requires distinct attestation and API hosts")
    for marker, host in zip((b"{{ATTESTATION_HOST}}", b"{{API_HOST}}"), hosts):
        if len(host) > 253 or not HOST.fullmatch(host.decode("ascii")):
            raise ValueError("Invalid native Caddy hostname")
        template = template.replace(marker, host)
    if supplied != template:
        raise ValueError("Only hostname edits are allowed in the native Caddyfile template")
    return tuple(host.decode("ascii") for host in hosts)


def caddy_routes(binary):
    # Caddy's ordinary path matcher ignores case. Match the raw path before
    # the query string on both ingress listeners without rewriting the URI.
    lines = []
    for i, (path, port) in enumerate(sorted(binary["routes"].items())):
        uri = "{http.request.orig_uri}"
        lines.append(f'@r{i} expression `{uri} == "{path}" || {uri}.startsWith("{path}?")`')
        lines.append(f"reverse_proxy @r{i} {APP_IP}:{port}")
    lines.append(f"reverse_proxy {APP_IP}:{binary['ports'][0]}")
    return "\n\t".join(lines).encode("ascii")


def platform_files(recipe: Path, binary, caddy, secrets=None):
    validate_caddy((recipe / "Caddyfile.template").read_bytes(), caddy)
    unit = (recipe / "veritee-app.service").read_text(encoding="utf-8")
    unit = unit.replace("{{PORT}}", str(binary["ports"][0]))
    unit = unit.replace("{{PORTS}}", ",".join(map(str, binary["ports"])))
    mounts = []
    for name in (secrets or {}).get("secret_names", []):
        mounts.append(f"BindReadOnlyPaths=/run/veritee/startup-secrets/{name}:/run/secrets/{name}")
    unit = unit.replace("{{SECRET_MOUNTS}}", "\n".join(mounts))
    return {
        "docker-compose.yml": (recipe / "docker-compose.yml").read_bytes(),
        "veritee-app.service": unit.encode("utf-8"),
        "Caddyfile.native": caddy.replace(b"reverse_proxy {$APP_UPSTREAM}", caddy_routes(binary)),
    }
