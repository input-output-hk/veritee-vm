"""Retrieve one pinned executable. No archive extraction or execution."""

import hashlib
from http.client import HTTPException
import io
import os
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

from .canonical_json import read_json
from .native_app import DIGEST, MAX_BINARY, https_host
from .native_elf import validate_elf
from .os_release_carrier import NoRedirect, PublicHTTPSHandler, RegistryRedirect, acr_blob_redirect

OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
ARTIFACT = "application/vnd.veritee.executable.v1"
EMPTY_CONFIG = "application/vnd.oci.empty.v1+json"


def _allowed(name):
    return {entry.strip().lower() for entry in os.environ.get(name, "").split(",") if entry.strip()}


class Download:
    """One budget for all requests, including authentication and redirects."""

    def __init__(self):
        self.deadline = time.monotonic() + 300
        self.redirects = 5
        self.hosts = _allowed("VERITEE_NATIVE_DOWNLOAD_HOSTS")
        proxy = os.environ.get("VERITEE_BUILD_HTTPS_PROXY")
        self.opener = build_opener(ProxyHandler({"https": proxy} if proxy else {}),
                                   NoRedirect(), PublicHTTPSHandler())

    def read(self, url, output, limit, *, digest=None, token=None, data=None, blob=False):
        origin = https_host(url)
        headers = {"Accept-Encoding": "identity"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if data is None and not blob and token:
            headers["Accept"] = OCI_MANIFEST

        while True:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Native download deadline")
            try:
                response = self.opener.open(Request(url, data=data, headers=headers),
                                            timeout=min(remaining, 30))
                break
            except RegistryRedirect as redirect:
                target = redirect.location
                if (data is not None or not self.redirects or (token and not blob)
                        or https_host(target, redirect=True) not in self.hosts
                        or (blob and not acr_blob_redirect(origin, target))):
                    raise ValueError("Unapproved native artifact redirect") from None
                headers.pop("Authorization", None)
                self.redirects -= 1
                url = target

        size = 0
        checksum = hashlib.sha256()
        with response:
            if response.status != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
                raise ValueError("Expected an unencoded, complete artifact response")
            while True:
                # Check the deadline between socket reads even on a slow stream.
                chunk = response.read1(min(65536, limit + 1 - size))
                if time.monotonic() >= self.deadline:
                    raise TimeoutError("Native download deadline")
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise ValueError("Native artifact exceeds the download limit")
                checksum.update(chunk)
                output.write(chunk)
        if digest is not None and checksum.hexdigest() != digest:
            raise ValueError("Native artifact SHA-256 mismatch")
        return size

    def json(self, url, limit, **kwargs):
        buffer = io.BytesIO()
        self.read(url, buffer, limit, **kwargs)
        obj = read_json(buffer.getvalue())
        if not isinstance(obj, dict):
            raise ValueError("Expected registry JSON object")
        return obj


def _layer(manifest):
    layers, config = manifest.get("layers"), manifest.get("config")
    if (manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != OCI_MANIFEST
            or manifest.get("artifactType") != ARTIFACT or not isinstance(config, dict)
            or config.get("mediaType") != EMPTY_CONFIG or config.get("size") != 2
            or config.get("digest") != "sha256:" + hashlib.sha256(b"{}").hexdigest()
            or "urls" in config or config.get("data", "e30=") != "e30="
            or not isinstance(layers, list) or len(layers) != 1):
        raise ValueError("Expected a single-file Veritee OCI artifact with an empty config")
    layer = layers[0]
    if (not isinstance(layer, dict) or layer.get("mediaType") != "application/octet-stream"
            or "urls" in layer or "data" in layer or type(layer.get("size")) is not int
            or not 0 < layer["size"] <= MAX_BINARY or not isinstance(layer.get("digest"), str)
            or not re.fullmatch("sha256:" + DIGEST, layer["digest"])):
        raise ValueError("Invalid native OCI layer")
    return layer


def _acr(download, reference, output, get_token):
    source, digest = reference.split("@sha256:")
    if source not in _allowed("VERITEE_NATIVE_ACR_REPOSITORIES"):
        raise ValueError("Approve this repository in VERITEE_NATIVE_ACR_REPOSITORIES")
    registry, repository = source.split("/", 1)
    # Scope the builder's login to this one repository. Only the registry may
    # receive the token, even when ACR redirects a blob to Azure Storage.
    form = urlencode({"grant_type": "refresh_token", "scope": f"repository:{repository}:pull",
                      "service": registry, "refresh_token": get_token(registry.split(".")[0])})
    token = download.json(f"https://{registry}/oauth2/token", 65536,
                          data=form.encode("ascii")).get("access_token")
    if not isinstance(token, str) or not token or not token.isprintable():
        raise ValueError("Invalid ACR pull token")
    base = f"https://{registry}/v2/{repository}"
    manifest = download.json(f"{base}/manifests/sha256:{digest}", 1024**2, digest=digest, token=token)
    layer = _layer(manifest)
    size = download.read(f"{base}/blobs/{layer['digest']}", output, layer["size"],
                         digest=layer["digest"][7:], token=token, blob=True)
    if size != layer["size"]:
        raise ValueError("ACR executable size mismatch")


def fetch(binary, path, get_token):
    download = Download()
    with path.open("xb") as output:
        try:
            if "artifact" in binary:
                _acr(download, binary["artifact"], output, get_token)
            else:
                if https_host(binary["url"]) not in download.hosts:
                    raise ValueError("Approve this hostname in VERITEE_NATIVE_DOWNLOAD_HOSTS")
                download.read(binary["url"], output, MAX_BINARY, digest=binary["sha256"])
        except HTTPError as error:
            raise ValueError(f"Native artifact retrieval failed (HTTP {error.code})") from None
        except (URLError, HTTPException, TimeoutError, ConnectionError):
            raise ValueError("Native artifact retrieval failed") from None
    validate_elf(path)
    path.chmod(0o555)
