#!/bin/bash
# Build the Trusted Platform U-Boot binaries. Runs inside the uboot-builder
# container; see the Makefile beside it for the host-side invocation.
#
# Inputs (environment):
#   UBOOT_VERSION     upstream release, e.g. 2026.07
#   UBOOT_SHA256      sha256 of u-boot-$UBOOT_VERSION.tar.bz2 (fail-closed)
#   UBOOT_FALLBACK_SHA256
#                     sha256 of the GitHub tag archive v$UBOOT_VERSION.tar.gz,
#                     fetched only when the release tarball cannot be (fail-closed)
#   UBOOT_CACHE_KEY   the key the caller derived from every build input; it is
#                     recorded in the manifest so a later run can prove the
#                     output matches its inputs without rebuilding
#   UBOOT_OWNER_GUID  SignatureOwner GUID written into the PK/KEK/db lists
# Directories (build/docker/run-builder.sh copies them with docker cp; a bind
# mount would be resolved on the Docker daemon's filesystem, which is not the
# checkout when the build runs in a CI job container):
#   /keys     PK.crt KEK.crt DB.crt (PEM or DER), copied in
#   /configs  Kconfig fragments + tpm-soft-spi.dts, copied in
#   /patches  U-Boot patches, copied in
#   /output   per-board artifacts + manifest.json, copied out when the build succeeds
#   /build/src  tarball cache, a named docker volume
#   /build/work scratch tree the source is unpacked into
# Test overrides (pkg/diskimage/uboot script test only; the container uses the
# defaults above): UBOOT_OUT_DIR, UBOOT_KEYS_DIR, UBOOT_CONFIGS_DIR,
# UBOOT_SRC_DIR and UBOOT_WORK_DIR replace those directories, and
# UBOOT_STOP_AFTER_SOURCE=1 ends the run once the verified source is unpacked.
set -euo pipefail

: "${UBOOT_VERSION:?UBOOT_VERSION is required}"
: "${UBOOT_SHA256:?UBOOT_SHA256 is required}"
: "${UBOOT_FALLBACK_SHA256:?UBOOT_FALLBACK_SHA256 is required}"
: "${UBOOT_CACHE_KEY:?UBOOT_CACHE_KEY is required}"
: "${UBOOT_OWNER_GUID:?UBOOT_OWNER_GUID is required}"
BOARDS="${UBOOT_BOARDS:-rpi_arm64 qemu_arm64}"
OUT="${UBOOT_OUT_DIR:-/output}"
KEYS="${UBOOT_KEYS_DIR:-/keys}"
CFG="${UBOOT_CONFIGS_DIR:-/configs}"
SRC="${UBOOT_SRC_DIR:-/build/src}"

EFI_GLOBAL_VARIABLE_GUID=8be4df61-93ca-11d2-aa0d-00e098032b8c
EFI_IMAGE_SECURITY_DATABASE_GUID=d719b2cb-3d3a-4596-a3bc-dad00e67656f

for f in PK.crt KEK.crt DB.crt; do
    [ -r "$KEYS/$f" ] || { echo "missing Secure Boot certificate $KEYS/$f" >&2; exit 2; }
done
for f in common-efi.config rpi_arm64-tpm.config qemu_arm64-tpm.config tpm-soft-spi.dts; do
    [ -r "$CFG/$f" ] || { echo "missing builder input $CFG/$f" >&2; exit 2; }
done

mkdir -p "$SRC" "$OUT"
# fetch URL DEST: bounded so a hanging mirror cannot eat the job.
fetch() {
    rm -f "$2.part"
    # Short connect timeout so an unreachable host (the release mirror has
    # timed out on CI) costs seconds, not minutes; redirects are followed
    # (the GitHub archive answers through codeload); a refused or timed-out
    # connection is retried a bounded number of times.
    if wget -q --connect-timeout=20 --read-timeout=60 --tries=3 --waitretry=5 \
        --retry-connrefused --max-redirect=10 -O "$2.part" "$1"; then
        mv "$2.part" "$2"
    else
        rm -f "$2.part"
        return 1
    fi
}

# Source: the release tarball first; if it cannot be downloaded, the GitHub
# tag archive for the same release. Each is verified fail-closed against
# its own pin; both unpack to u-boot-$UBOOT_VERSION/.
tarball="u-boot-${UBOOT_VERSION}.tar.bz2"
fallback="u-boot-${UBOOT_VERSION}-github.tar.gz"
src_sha="$UBOOT_SHA256"
tar_flags=-xjf
use_fallback() {
    tarball="$fallback"
    src_sha="$UBOOT_FALLBACK_SHA256"
    tar_flags=-xzf
}
release_url="https://ftp.denx.de/pub/u-boot/$tarball"
fallback_url="https://github.com/u-boot/u-boot/archive/refs/tags/v${UBOOT_VERSION}.tar.gz"
if [ -f "$SRC/$tarball" ]; then
    : # cached release tarball
elif [ -f "$SRC/$fallback" ]; then
    # A cached fallback archive: do not wait on the release mirror again.
    use_fallback
else
    echo "downloading $tarball"
    if ! fetch "$release_url" "$SRC/$tarball"; then
        echo "release tarball unavailable; falling back to the GitHub tag archive v${UBOOT_VERSION}"
        if ! fetch "$fallback_url" "$SRC/$fallback"; then
            echo "error: neither $release_url nor $fallback_url could be downloaded" >&2
            exit 1
        fi
        use_fallback
    fi
fi
echo "$src_sha  $SRC/$tarball" | sha256sum -c - >/dev/null
echo "verified $tarball"

work="${UBOOT_WORK_DIR:-/build/work}"
rm -rf "$work"; mkdir -p "$work"
tar -C "$work" "$tar_flags" "$SRC/$tarball"
srctree="$work/u-boot-${UBOOT_VERSION}"
cd "$srctree"
if [ "${UBOOT_STOP_AFTER_SOURCE:-0}" = 1 ]; then echo "source ready: $srctree"; exit 0; fi

# --- Local patches --------------------------------------------------------
# Applied in name order; each is a cache-key input (see the Makefile beside
# this script and pkg/diskimage/uboot.CacheKey), so a changed patch is a new
# build. A patch that no longer applies fails the build rather than being
# skipped: a binary built without it is not the binary the platform tested.
for p in /patches/*.patch; do
    [ -e "$p" ] || continue
    echo "applying $(basename "$p")"
    patch -p1 --no-backup-if-mismatch < "$p"
done

# --- Secure Boot variable preseed -------------------------------------------
# U-Boot's efi_var_seed.S incbins $(srctree)/$(CONFIG_EFI_VAR_SEED_FILE), so the
# store is created in the source root. Variables carry NV|BS|RT|AT exactly as
# an authenticated SetVariable would have written them; the preseed path
# trusts them because they were compiled in.
python3 /build/mkesl.py --cert "$KEYS/PK.crt"  --owner "$UBOOT_OWNER_GUID" --out "$work/PK.esl"
python3 /build/mkesl.py --cert "$KEYS/KEK.crt" --owner "$UBOOT_OWNER_GUID" --out "$work/KEK.esl"
python3 /build/mkesl.py --cert "$KEYS/DB.crt"  --owner "$UBOOT_OWNER_GUID" --out "$work/db.esl"
rm -f ubootefi.var
python3 tools/efivar.py set -i ubootefi.var -n PK  -g "$EFI_GLOBAL_VARIABLE_GUID"          -a nv,bs,rt,at -t file -d "$work/PK.esl"
python3 tools/efivar.py set -i ubootefi.var -n KEK -g "$EFI_GLOBAL_VARIABLE_GUID"          -a nv,bs,rt,at -t file -d "$work/KEK.esl"
python3 tools/efivar.py set -i ubootefi.var -n db  -g "$EFI_IMAGE_SECURITY_DATABASE_GUID" -a nv,bs,rt,at -t file -d "$work/db.esl"
python3 tools/efivar.py print -i ubootefi.var

# require_config FILE FRAGMENT: every "CONFIG_X=y" / "CONFIG_X=..." line of the
# fragment must survive olddefconfig; a silently dropped option (unmet
# dependency) is a build failure, not a warning.
require_config() {
    local config="$1" fragment="$2" line on
    while IFS= read -r line; do
        case "$line" in
            ''|'#'*) continue ;;
        esac
        grep -qxF "$line" "$config" || { echo "$fragment: $line was dropped by Kconfig (unmet dependency?)" >&2; exit 3; }
    done < "$fragment"
    # and every "# CONFIG_X is not set" line must not have come back as =y
    # (a fragment turning an option off that the defconfig selects).
    # (grep exits 1 when a fragment has no such line; under set -e that
    # must not end the build.)
    local off
    off=$(grep -E '^# CONFIG_[A-Z0-9_]+ is not set$' "$fragment" || true)
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        on="${line#\# }"; on="${on% is not set}=y"
        # (`grep && {...}` as the loop's last command would make the
        # function return 1 when the option is correctly off, and set -e
        # would end the build there, silently.)
        if grep -qxF "$on" "$config"; then
            echo "$fragment: ${on%=y} is still enabled (selected by something else?)" >&2
            exit 3
        fi
    done <<< "$off"
}

boards_json=""
for board in $BOARDS; do
    echo "=== building $board"
    obj="$work/out-$board"
    make -s O="$obj" "${board}_defconfig"
    # efi_var_seed.S incbins CONFIG_EFI_VAR_SEED_FILE relative to the assembler's
    # working directory (the O= build tree) while the Makefile dependency names
    # $(srctree)/<file>; an out-of-tree build therefore needs the seed in both.
    cp ubootefi.var "$obj/ubootefi.var"
    ./scripts/kconfig/merge_config.sh -m -O "$obj" "$obj/.config" "$CFG/common-efi.config" "$CFG/${board}-tpm.config" >/dev/null
    make -s O="$obj" olddefconfig
    require_config "$obj/.config" "$CFG/common-efi.config"
    require_config "$obj/.config" "$CFG/${board}-tpm.config"
    make -s O="$obj" -j"$(nproc)" u-boot.bin
    dest="$OUT/$board"
    rm -rf "$dest"; mkdir -p "$dest"
    cp "$obj/u-boot.bin" "$dest/u-boot.bin"
    cp "$obj/.config" "$dest/u-boot.config"
    if [ "$board" = "rpi_arm64" ]; then
        mkdir -p "$dest/overlays"
        dtc -@ -I dts -O dtb -o "$dest/overlays/tpm-soft-spi.dtbo" "$CFG/tpm-soft-spi.dts"
    fi
    (cd "$dest" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
    boards_json="${boards_json:+$boards_json, }\"$board\""
    echo "=== $board: $(stat -c %s "$dest/u-boot.bin") bytes"
done

cat > "$OUT/manifest.json" <<JSON
{
  "uboot_version": "$UBOOT_VERSION",
  "tarball_sha256": "$src_sha",
  "cache_key": "$UBOOT_CACHE_KEY",
  "owner_guid": "$UBOOT_OWNER_GUID",
  "boards": [$boards_json],
  "measured_pcrs": [0, 1, 2, 4, 5, 7],
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
JSON
echo "done: $OUT/manifest.json"
