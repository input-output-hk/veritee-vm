#!/usr/bin/env bash
set -euo pipefail
trap 'chown -R --no-dereference "$OUTPUT_UID:$OUTPUT_GID" /workdir' EXIT

# Each builder carries only its own profiles. The bare-metal build has no
# attestation service yet, so Azure attestation flags do not apply.
case "$OS_CONFIG" in
    config-azure.yaml|config-azure.debug.yaml)
        case "$ATTESTATION_MODE" in maa|raw-sev-snp) ;; *) exit 2 ;; esac
        case "$ALLOW_UNBOUND_ATTESTATION" in true|false) ;; *) exit 2 ;; esac
        if [[ "$ALLOW_UNBOUND_ATTESTATION" == true && "$OS_CONFIG" != config-azure.debug.yaml ]]; then
            echo 'Unbound attestation requires the debug profile' >&2
            exit 2
        fi
        ;;
    config-bare-metal.yaml)
        [[ -z "${ATTESTATION_MODE:-}" && "${ALLOW_UNBOUND_ATTESTATION:-false}" == false ]] || exit 2
        ;;
    *) exit 2 ;;
esac
cp -a /src/project/. .
for phase in initrd rootfs; do
    (
        cd "$phase"
        while IFS= read -r -d '' template; do
            /root/.local/bin/render_template "../$OS_CONFIG" "$template"
            chmod --reference="$template" "${template%.j2}"
            rm "$template"
        done < <(find . -type f -name '*.j2' -print0)
        /root/.local/bin/mkosi --debug
    )
done
cp --sparse=always rootfs/image.raw /workdir/out/disk.raw
cp rootfs/image.manifest /workdir/out/disk.manifest
cp initrd/image.manifest /workdir/out/initrd.manifest
if [[ "$OS_CONFIG" == config-bare-metal.yaml ]]; then
    # mkosi extracts these from the final UKI. Its initrd includes the kernel
    # modules, and its command line binds the dm-verity root.
    cp rootfs/image.vmlinuz /workdir/out/vmlinuz
    cp rootfs/image.initrd /workdir/out/initrd
    python3 - <<'PY'
from pathlib import Path
import re
import pefile

with pefile.PE("rootfs/image.efi", fast_load=True) as uki:
    section, = (s for s in uki.sections if s.Name == b".cmdline")
    cmdline = section.get_data()[:section.Misc_VirtualSize].rstrip(b"\0")
roots = [arg for arg in cmdline.split() if arg.startswith(b"roothash=")]
if len(roots) != 1 or not re.fullmatch(rb"roothash=[0-9a-f]{64}", roots[0]):
    raise SystemExit("Expected one dm-verity root hash on the UKI command line")
Path("/workdir/out/cmdline").write_bytes(cmdline)
PY
else
    cp initrd/image /workdir/out/initrd_image.cpio.zst
fi
