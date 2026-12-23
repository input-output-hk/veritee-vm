# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

ARG ALLOW_UNBOUND_ATTESTATION=false

# debian:trixie-20251208-slim
FROM debian@sha256:e711a7b30ec1261130d0a121050b4ed81d7fb28aeabcf4ea0c7876d4e9f5aca2 AS tools

# The pinned slim base has no CA bundle. Bootstrap only the trust roots
# from the exact Debian package later installed from the HTTPS snapshot.
COPY veritee-os/bootstrap/ca-certificates_20250419_all.deb /tmp/ca-certificates.deb
RUN echo 'ef590f89563aa4b46c8260d49d1cea0fc1b181d19e8df3782694706adf05c184  /tmp/ca-certificates.deb' | sha256sum -c - && \
    mkdir -p /tmp/ca-bootstrap /usr/local/share/veritee && \
    dpkg-deb -x /tmp/ca-certificates.deb /tmp/ca-bootstrap && \
    find /tmp/ca-bootstrap/usr/share/ca-certificates/mozilla \
        -type f -name '*.crt' -print0 \
        | sort -z \
        | xargs -0 cat > /usr/local/share/veritee/bootstrap-ca.crt && \
    printf '%s\n' \
        'Acquire::https::CaInfo "/usr/local/share/veritee/bootstrap-ca.crt";' \
        > /etc/apt/apt.conf.d/00veritee-bootstrap-ca && \
    rm -rf /tmp/ca-bootstrap /tmp/ca-certificates.deb

RUN rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* && \
printf '%s\n' \
'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20251208T000000Z/ trixie main contrib non-free non-free-firmware' \
'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20251208T000000Z/ trixie-backports main contrib non-free non-free-firmware' \
> /etc/apt/sources.list && \
apt-get update
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get install --assume-yes --no-install-recommends \
    ca-certificates=20250419 && \
    rm -f /etc/apt/apt.conf.d/00veritee-bootstrap-ca \
        /usr/local/share/veritee/bootstrap-ca.crt && \
    test -s /etc/ssl/certs/ca-certificates.crt && \
    apt-get update
RUN apt-get install --assume-yes --no-install-recommends \
    cryptsetup=2:2.7.5-2 \
    git=1:2.47.3-0+deb13u1 \
    btrfs-progs=6.14-1 \
    bubblewrap=0.11.0-2 \
    debian-archive-keyring=2025.1 \
    dnf=4.23.0-1 \
    e2fsprogs=1.47.2-3+b3 \
    erofs-utils=1.8.6-1 \
    mtools=4.0.48-1 \
    ovmf=2025.02-8 \
    python3-pefile=2024.8.26-2.1 \
    python3-pyelftools=0.32-1 \
    squashfs-tools=1:4.6.1-1 \
    systemd-container=257.9-1~deb13u1 \
    xfsprogs=6.13.0-2+b1 \
    zypper=1.14.89-1
COPY update_systemd.sh .
RUN bash update_systemd.sh

# ubuntu:resolute-20260421
FROM ubuntu@sha256:d31acef2a964b6df1f2b7e20a1525c4f2378024e087a4f8a8a9a4247e6a79573 AS guest-rust-builder
ENV SOURCE_DATE_EPOCH=946684800
ENV TZ=UTC
ENV DEBIAN_FRONTEND=noninteractive

# Use the guest's frozen Ubuntu repository for both compilers.
COPY --from=tools /etc/ssl/certs/ca-certificates.crt /usr/local/share/veritee/bootstrap-ca.crt
COPY --chmod=0644 veritee-os/mkosi/rootfs/mkosi.pkgmngr/usr/share/keyrings/ubuntu-archive-keyring.gpg /usr/share/keyrings/ubuntu-archive-keyring.gpg
COPY veritee-os/mkosi/rootfs/mkosi.pkgmngr/etc/apt/sources.list /etc/apt/sources.list
COPY veritee-os/mkosi/rootfs/mkosi.pkgmngr/etc/apt/apt.conf.d/99force-sources /etc/apt/apt.conf.d/99force-sources
# Let APT prefer the snapshot's xz indexes.
RUN rm -f /etc/apt/sources.list.d/* /etc/apt/apt.conf.d/docker-gzip-indexes && \
    printf '%s\n' \
        'Acquire::https::CaInfo "/usr/local/share/veritee/bootstrap-ca.crt";' \
        > /etc/apt/apt.conf.d/00veritee-bootstrap-ca && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates=20261130ubuntu0.26.04.1 curl=8.18.0-1ubuntu2.8 build-essential=12.12ubuntu2.26.04.2 && \
    rm /etc/apt/apt.conf.d/00veritee-bootstrap-ca /usr/local/share/veritee/bootstrap-ca.crt

ARG RUSTUP_VERSION="1.28.1"
ARG RUST_TOOLCHAIN="1.89.0"
ARG RUSTUP_SHA256="a3339fb004c3d0bb9862ba0bce001861fe5cbde9c10d16591eb3f39ee6cd3e7f"

RUN curl -fsSL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" && \
    echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - && \
    chmod +x /tmp/rustup-init && \
    /tmp/rustup-init -y --profile minimal --default-toolchain "${RUST_TOOLCHAIN}" && \
    rm /tmp/rustup-init

ENV PATH="/root/.cargo/bin:${PATH}"

FROM guest-rust-builder AS attestation-server
RUN apt-get install --no-install-recommends -y \
    pkg-config=2.5.1-4 libssl-dev=3.5.5-1ubuntu3.8 libtss2-dev=4.1.3-6 \
    libxmlsec1-dev=1.3.9-1 libxml2-dev=2.15.2+dfsg-0.1ubuntu0.3 clang-21=1:21.1.8-6ubuntu1

ARG ATTESTATION_MODE="maa"
ARG ALLOW_UNBOUND_ATTESTATION="false"

WORKDIR /build
COPY server/azure_attestation_server attestation_server
COPY server/akx akx

RUN cd attestation_server && \
    case "$ATTESTATION_MODE" in \
        maa) cargo_feature="maa" ;; \
        raw-sev-snp) cargo_feature="raw-report" ;; \
        *) echo "Unsupported ATTESTATION_MODE: $ATTESTATION_MODE (expected maa or raw-sev-snp)" >&2; exit 2 ;; \
    esac && \
    case "$ALLOW_UNBOUND_ATTESTATION" in \
        false) ;; \
        true) cargo_feature="$cargo_feature,dev-unbound-attestation" ;; \
        *) echo "Unsupported ALLOW_UNBOUND_ATTESTATION: $ALLOW_UNBOUND_ATTESTATION (expected true or false)" >&2; exit 2 ;; \
    esac && \
    cargo build --release --locked --no-default-features --features "$cargo_feature"

FROM guest-rust-builder AS egress-proxy
WORKDIR /build/egress_proxy
COPY server/egress_proxy .
RUN cargo build --release --locked

FROM tools AS verified-docker-apt
RUN apt-get install --assume-yes --no-install-recommends gpgv=2.4.7-21+b3
WORKDIR /workdir
COPY veritee-os/docker-apt docker-apt
RUN python3 docker-apt/verify.py stage docker-apt/packages docker-packages

# Assemble the mkosi project here: component builds and destinations belong
# together, and new files do not need another copy command in the runner.
FROM scratch AS os-project-common
COPY veritee-os/mkosi/initrd /initrd
COPY veritee-os/mkosi/rootfs /rootfs
COPY --from=verified-docker-apt /workdir/docker-packages /docker-packages

# Cloud services and the vTPM boot checks belong to the Azure guest only.
FROM os-project-common AS azure-os-project
COPY veritee-os/config-azure*.yaml /
COPY veritee-os/mkosi/azure/rootfs /rootfs
COPY veritee-os/measured_setup/main.py veritee-os/measured_setup/app_disk.py veritee-os/measured_setup/egress.py /rootfs/mkosi.extra/opt/measured_setup/
COPY cli/veritee/proxy_policy.py /rootfs/mkosi.extra/opt/measured_setup/proxy_policy.py
COPY --chmod=0755 --from=attestation-server /build/attestation_server/target/release/attestation_server /rootfs/mkosi.extra/usr/local/bin/attestation_server
COPY --chmod=0755 --from=egress-proxy /build/egress_proxy/target/release/temenos-egress-proxy /rootfs/mkosi.extra/usr/local/bin/temenos-egress-proxy
COPY services/azure-provisioning.service services/attestation_server.service /rootfs/mkosi.extra/etc/systemd/system/
COPY services/start_ssh.service services/restart-serial-console.service /rootfs/mkosi.debug/etc/systemd/system/
COPY services/measured-setup-debug.conf /rootfs/mkosi.debug/etc/systemd/system/measured-setup.service.d/debug.conf

FROM azure-os-project AS os-project-false

FROM azure-os-project AS os-project-true
COPY build/allow-unbound-attestation.conf /rootfs/mkosi.debug/etc/systemd/system/attestation_server.service.d/allow-unbound-attestation.conf

FROM os-project-${ALLOW_UNBOUND_ATTESTATION} AS os-project

# Apply provider-wide overrides to both stages, then the stage-specific files.
FROM os-project-common AS bare-metal-os-project
COPY veritee-os/config-bare-metal.yaml /
COPY veritee-os/mkosi/bare-metal/common /initrd
COPY veritee-os/mkosi/bare-metal/common /rootfs
COPY veritee-os/mkosi/bare-metal/initrd /initrd
COPY veritee-os/mkosi/bare-metal/rootfs /rootfs

FROM tools AS mkosi-builder
ENV SOURCE_DATE_EPOCH=946684800 TZ=UTC
ENV PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /workdir
RUN apt-get install --assume-yes --no-install-recommends \
    python3-pip=25.1.1+dfsg-1 \
    python3-setuptools=78.1.1-0.1 python3-setuptools-scm=8.2.1-1 \
    python3-poetry-core=2.1.2-2 python3-jinja2=3.1.6-1 \
    python3-markupsafe=2.1.5-1+b3 python3-yaml=6.0.2-1+b2
# Build backends and renderer dependencies come from the Debian snapshot.
RUN python3 -m pip install --user --break-system-packages --no-build-isolation --no-deps \
    git+https://github.com/systemd/mkosi.git@0f11ffe01a96fd0f6731bd2c98246ee19f2add16
RUN rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* && \
    printf '%s\n' 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20251208T000000Z/ trixie main contrib non-free non-free-firmware' > /etc/apt/sources.list && \
    apt-get update && apt-get install --assume-yes --no-install-recommends \
    dosfstools=4.2-1.2 cpio=2.15+dfsg-2 zstd=1.5.7+dfsg-1 kmod=34.2-2 \
    ubuntu-keyring=2023.11.28.1-0.2 curl=8.14.1-2+deb13u2 wget=1.25.0-2 \
    reprepro=5.4.6+really5.3.2-1 apt-utils=3.0.3
# APT 3.0.3 can exhaust memory while retrying slow downloads (Debian #1111554).
# These security-update bytes were checked against Debian's signed package index.
ADD --checksum=sha256:15c2030e0fb46580af4f1b4cc303f4bd26da781b004e99763bc9eff7cf8e19b8 https://snapshot.debian.org/archive/debian-security/20261105T000000Z/pool/updates/main/a/apt/apt_3.0.4_amd64.deb /tmp/apt-update/apt.deb
ADD --checksum=sha256:577eb8f489de419290102364892dbd13ca256297b61f96d61b114fd4ac18be41 https://snapshot.debian.org/archive/debian-security/20261105T000000Z/pool/updates/main/a/apt/libapt-pkg7.0_3.0.4_amd64.deb /tmp/apt-update/libapt.deb
ADD --checksum=sha256:a77b3af564bb5143e7babb6aa6b098c6426be56b3811623748afc700a0af0e8c https://snapshot.debian.org/archive/debian-security/20261105T000000Z/pool/updates/main/a/apt/apt-utils_3.0.4_amd64.deb /tmp/apt-update/apt-utils.deb
RUN dpkg --install /tmp/apt-update/libapt.deb /tmp/apt-update/apt.deb /tmp/apt-update/apt-utils.deb && \
    rm -rf /tmp/apt-update && apt-get --version
COPY veritee-os/render_template /src/render_template
RUN python3 -m pip install --user --break-system-packages --no-build-isolation --no-deps /src/render_template

FROM mkosi-builder AS snp-os-builder
COPY build/snp-os.sh /usr/local/bin/build-snp-os
WORKDIR /workdir
ENTRYPOINT ["bash", "/usr/local/bin/build-snp-os"]

FROM snp-os-builder AS azure-snp-os-builder
COPY --from=os-project / /src/project

FROM snp-os-builder AS bare-metal-snp-os-builder
COPY --from=bare-metal-os-project / /src/project
# Keep the checkout umask out of files that mkosi copies to the guest.
RUN find /src/project/rootfs /src/project/initrd -type d -exec chmod 0755 {} + && \
    find /src/project/rootfs /src/project/initrd -type f -perm /111 -exec chmod 0755 {} + && \
    find /src/project/rootfs /src/project/initrd -type f ! -perm /111 -exec chmod 0644 {} +

FROM mkosi-builder AS docker-apt-install-test
COPY veritee-os/docker-apt /workdir/docker-apt
COPY --from=verified-docker-apt /workdir/docker-packages /workdir/docker-packages
COPY veritee-os/mkosi/rootfs/mkosi.pkgmngr /workdir/mkosi.pkgmngr
ENTRYPOINT ["python3", "/workdir/docker-apt/install_test.py", "/root/.local/bin/mkosi", "/workdir/docker-packages", "/workdir/mkosi.pkgmngr", "/workdir/install-result.json"]

FROM tools AS app-disk-builder
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ENV SOURCE_DATE_EPOCH=946684800 TZ=UTC
# dockerd links libnftables even when its bridge/firewall integration is disabled.
RUN apt-get install --assume-yes --no-install-recommends libnftables1
COPY --from=verified-docker-apt /workdir/docker-packages /tmp/docker-packages
# Use the same verified Docker version in every isolated image exporter.
RUN for package in /tmp/docker-packages/*.deb; do \
        dpkg-deb --fsys-tarfile "$package" | tar --extract --keep-directory-symlink --directory /; \
    done && \
    rm -rf /tmp/docker-packages && dockerd --version
COPY veritee-os/app-disk /src/app-disk
COPY veritee-os/mkosi/extend-os.repart /src/extend-os.repart
COPY veritee-os/mkosi/combined.repart /src/combined.repart
COPY build/app-images.conf /src/app-images.conf
COPY build/app-disk.sh /usr/local/bin/build-app-disk
WORKDIR /workdir
ENTRYPOINT ["bash", "/usr/local/bin/build-app-disk"]

