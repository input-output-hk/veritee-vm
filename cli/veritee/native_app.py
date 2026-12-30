"""Native application inputs and deterministic files shared with measured setup."""

from pathlib import Path
import re
from urllib.parse import urlsplit


if __package__:
    from .proxy_policy import APP_PROXY_GATEWAY, APP_PROXY_PORT, validate_proxy_allowed_paths
else:  # Measured setup installs the same two modules side by side.
    from proxy_policy import APP_PROXY_GATEWAY, APP_PROXY_PORT, validate_proxy_allowed_paths


APP_IP = "172.30.255.3"
CACHE_DIR = "/var/cache/app"
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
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
    source = binary.keys() - {"ports", "routes", "env_aliases"}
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
        raise ValueError("app_binary needs one source (artifact or url and sha256) and ports. "
                         "Only routes and env_aliases are optional.")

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
    application_environment(binary)
    normalized = {**binary, "routes": routes}
    if not normalized.get("env_aliases"):
        normalized.pop("env_aliases", None)
    return normalized


def application_environment(binary):
    """Build the complete execve environment without consulting the host."""
    ports = binary["ports"]
    values = {"PORT": str(ports[0]), "PORTS": ",".join(map(str, ports)), "XDG_CACHE_HOME": CACHE_DIR}
    proxy = f"http://{APP_PROXY_GATEWAY}:{APP_PROXY_PORT}"
    env = {**values, "SSL_CERT_FILE": CA_BUNDLE}
    for key, value in (("HTTP_PROXY", proxy), ("HTTPS_PROXY", proxy), ("NO_PROXY", "127.0.0.1,localhost,::1")):
        env[key] = env[key.lower()] = value

    # Only names enter the unit from metadata. Values always come from the
    # measured ports or the private cache, never from project-supplied text.
    aliases = binary.get("env_aliases", {})
    if not isinstance(aliases, dict):
        raise ValueError("app_binary.env_aliases must be an object")
    for name in sorted(aliases):
        source = aliases[name]
        if (not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", name) or name in env
                or name in {"PATH", "HOME", "TMPDIR", "IFS", "ENV", "BASH_ENV", "GCONV_PATH"}
                or name.startswith("LD_")):
            raise ValueError("Invalid or reserved app_binary.env_aliases name")
        if not isinstance(source, str) or source not in values:
            raise ValueError("env_aliases can alias PORT, PORTS or XDG_CACHE_HOME once each")
        env[name] = values.pop(source)
    return env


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
    # Caddy's path matcher ignores case. The path placeholder is decoded, so
    # also require a literal spelling on the wire. Leave the query untouched.
    lines = []
    for i, (path, port) in enumerate(sorted(binary["routes"].items())):
        lines.append(
            f'@r{i} expression `{{http.request.orig_uri.path}} == "{path}"'
            ' && !{http.request.orig_uri}.matches("^[^?]*%")`'
        )
        lines.append(f"reverse_proxy @r{i} {APP_IP}:{port}")
    lines.append(f"reverse_proxy {APP_IP}:{binary['ports'][0]}")
    return "\n\t".join(lines).encode("ascii")


def platform_files(recipe: Path, binary, caddy, secrets=None):
    validate_caddy((recipe / "Caddyfile.template").read_bytes(), caddy)
    unit = (recipe / "veritee-app.service").read_text(encoding="utf-8")
    unit = unit.replace("{{CACHE_DIR}}", CACHE_DIR).replace("{{CA_BUNDLE}}", CA_BUNDLE)
    environment = application_environment(binary)
    unit = unit.replace("{{APP_ENV}}", " ".join(f"{key}={value}" for key, value in environment.items()))
    mounts = []
    for name in (secrets or {}).get("secret_names", []):
        mounts.append(f"BindReadOnlyPaths=/run/veritee/startup-secrets/{name}:/run/secrets/{name}")
    unit = unit.replace("{{SECRET_MOUNTS}}", "\n".join(mounts))
    return {
        "docker-compose.yml": (recipe / "docker-compose.yml").read_bytes(),
        "veritee-app.service": unit.encode("utf-8"),
        "Caddyfile.native": caddy.replace(b"reverse_proxy {$APP_UPSTREAM}", caddy_routes(binary)),
    }
