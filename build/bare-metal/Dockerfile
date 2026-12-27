# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# The firmware toolchain is independent of the Ubuntu version inside the guest.
FROM ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS tools
ENV SOURCE_DATE_EPOCH=946684800 TZ=UTC LC_ALL=C DEBIAN_FRONTEND=noninteractive
SHELL ["/bin/bash", "-eo", "pipefail", "-c"]
COPY veritee-os/bootstrap/ca-certificates_20250419_all.deb /tmp/ca.deb
COPY veritee-os/mkosi/rootfs/mkosi.pkgmngr/etc/apt/apt.conf.d/99force-sources /etc/apt/apt.conf.d/
RUN <<'BUILD'
echo 'ef590f89563aa4b46c8260d49d1cea0fc1b181d19e8df3782694706adf05c184  /tmp/ca.deb' | sha256sum -c -
dpkg-deb -x /tmp/ca.deb /tmp/ca
cat /tmp/ca/usr/share/ca-certificates/mozilla/*.crt > /tmp/ca.crt
rm /etc/apt/sources.list.d/ubuntu.sources /etc/apt/apt.conf.d/docker-gzip-indexes
for suite in noble noble-updates noble-security noble-backports; do
    echo "deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://snapshot.ubuntu.com/ubuntu/20261225T000000Z $suite main universe"
done > /etc/apt/sources.list
apt-get -o Acquire::https::CaInfo=/tmp/ca.crt update
apt-get -o Acquire::https::CaInfo=/tmp/ca.crt install -y --no-install-recommends \
    ca-certificates=20261130ubuntu0.24.04.1 git=1:2.43.0-1ubuntu7.5 curl=8.5.0-2ubuntu10.17 \
    build-essential=12.10ubuntu1 gcc-13=13.3.0-6ubuntu2~24.04.2 binutils=2.42-4ubuntu2.12 \
    python3=3.12.3-0ubuntu2.1 uuid-dev=2.39.3-9ubuntu6.7 perl=5.38.2-3.2ubuntu0.9 \
    nasm=2.16.01-1build1 acpica-tools=20230628-1 cmake=3.28.3-1build7 \
    libclang1-18=1:18.1.3-1ubuntu1 libclang-common-18-dev=1:18.1.3-1ubuntu1
BUILD
COPY --chmod=0755 build/bare-metal/source.sh /usr/local/bin/export-source

# EDK II stable 202611. OVMF speaks to the SVSM vTPM and variable service.
FROM tools AS firmware
WORKDIR /work/edk2
RUN --mount=type=tmpfs,target=/fetch export-source https://github.com/tianocore/edk2.git \
    556dcfb466e9f05affeaff881d738807f8156d3c \
    BaseTools/Source/C/BrotliCompress/brotli CryptoPkg/Library/MbedTlsLib/mbedtls \
    CryptoPkg/Library/OpensslLib/openssl MdeModulePkg/Library/BrotliCustomDecompressLib/brotli \
    MdeModulePkg/Universal/RegularExpressionDxe/oniguruma MdePkg/Library/BaseFdtLib/libfdt \
    MdePkg/Library/MipiSysTLib/mipisyst SecurityPkg/DeviceSecurity/SpdmLib/libspdm
RUN --network=none <<'BUILD'
export PYTHON_COMMAND=/usr/bin/python3 PYTHON3_ENABLE=TRUE
make -j4 -C BaseTools/
source ./edksetup.sh --reconfig
# Veritee boots from a local disk. The unused iSCSI driver also varies in linker padding.
build -p OvmfPkg/OvmfPkgX64.dsc -a X64 -b RELEASE -t GCC -n 4 -q \
    -D TPM2_ENABLE -D QEMU_PV_VARS -D NETWORK_ISCSI_ENABLE=FALSE
cp Build/OvmfX64/RELEASE_GCC/FV/OVMF.fd /OVMF.fd
BUILD

# Keep source paths fixed. The SVSM and its TPM implementation embed them.
FROM tools AS svsm
WORKDIR /work/svsm
ENV PATH="/rust/bin:${PATH}" CARGO_HOME=/work/cargo CARGO_BUILD_JOBS=4
COPY build/bare-metal/rust.sha256 /rust.sha256
RUN --mount=type=tmpfs,target=/fetch <<'BUILD'
cd /fetch
mkdir /rust
while read -r hash file; do
    curl -fsSL --retry 4 -o "$file" "https://static.rust-lang.org/dist/2025-06-26/$file"
    echo "$hash  $file" | sha256sum -c -
    top=${file%.tar.xz}
    component=$(tar -xJOf "$file" "$top/components")
    tar -xf "$file" --strip-components=2 -C /rust "$top/$component"
done < /rust.sha256
BUILD

# COCONUT-SVSM v2026.12-devel. The gitlinks pin the TPM, OpenSSL and packit.
RUN --mount=type=tmpfs,target=/fetch export-source https://github.com/coconut-svsm/svsm.git \
    1e148074562c5bfa7512317028bd647464682e57 libtcgtpm/deps/openssl libtcgtpm/deps/tpm-20-ref packit
RUN CARGO_NET_GIT_FETCH_WITH_CLI=true cargo fetch --locked
COPY build/bare-metal/snp.json /snp.json
COPY --from=firmware /OVMF.fd /result/OVMF.fd
RUN --network=none <<'BUILD'
export FW_FILE=/result/OVMF.fd CARGO_NET_OFFLINE=true
cargo run --locked --offline --release --package xbuild -- --release --offline /snp.json
cp bin/svsm-snp.igvm /result/
cd /result
/work/svsm/target/release/igvmmeasure --check-kvm --platform sev-snp svsm-snp.igvm measure --bare > launch-measurement.txt
sha256sum OVMF.fd svsm-snp.igvm launch-measurement.txt > SHA256SUMS
BUILD

# Compare the SNP launch digest, which is distinct from the IGVM file hash.
RUN --network=none --mount=type=bind,source=build/bare-metal/expected-measurement.txt,target=/expected \
    diff -u /expected /result/launch-measurement.txt

FROM scratch AS launch
COPY --from=svsm /result/ /
