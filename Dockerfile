# Reproducible, fail-closed build of Omarchy shim 16.1 for x86_64 and aarch64.
#
# Verify submitted binaries, toolchain lock, and SPDX SBOM (Docker or Podman):
#   docker build --no-cache --progress=plain -t omarchy-shim .
#   podman build --no-cache -t omarchy-shim .
#
# Cut fresh artifacts into ./out when updating shim, CA, or SBAT, then refresh SHA256SUMS:
#   docker build --no-cache --target artifacts --output type=local,dest=out .
#   (cd out && sha256sum shimx64.efi mmx64.efi fbx64.efi BOOTX64.CSV \
#     shimaa64.efi mmaa64.efi fbaa64.efi BOOTAA64.CSV toolchain.lock sbom.spdx.json > SHA256SUMS)
#
# Single-arch linux/amd64 digest of debian:trixie (2026-11-23) with a fully
# qualified registry name so Docker, Podman, and arm64 hosts get the exact same toolchain.
ARG BUILD_PLATFORM=linux/amd64
ARG BASE_IMAGE=docker.io/library/debian:trixie
ARG BASE_IMAGE_DIGEST=sha256:1c2fd3096624441883bc13fd646c376664b3ee8a990fde0f6246e567349512e9
FROM --platform=${BUILD_PLATFORM} ${BASE_IMAGE}@${BASE_IMAGE_DIGEST} AS build

# Deterministic environment: Root CA notBefore (2026-11-24T12:13:50Z).
# Setting SOURCE_DATE_EPOCH also forces UNAME=buildhost in shim's Makefile.
ENV SOURCE_DATE_EPOCH=1795522430 \
    LC_ALL=C \
    TZ=UTC \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONFAULTHANDLER=1 \
    PYTHONUNBUFFERED=1

ARG BASE_IMAGE
ARG BASE_IMAGE_DIGEST
ARG DEBIAN_SNAPSHOT=20261124T000000Z

# Install frozen toolchain from snapshot.debian.org with APT signature enforcement.
# APT cryptographically verifies Release.gpg against debian-archive-keyring baked
# into the digest-pinned base image; every installed package version is locked into
# /out/toolchain.lock and verified against the committed toolchain.lock in verify.
RUN set -eu \
 && printf '=== [%s] Installing frozen Debian toolchain ===\n' "$(date -R)" \
 && rm -f /etc/apt/sources.list.d/* \
 && printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s trixie main\n' \
      "${DEBIAN_SNAPSHOT}" > /etc/apt/sources.list \
 && apt-get \
      -o Acquire::AllowInsecureRepositories=false \
      -o Acquire::AllowDowngradeToInsecureRepositories=false \
      -o Acquire::Retries=5 \
      -o Acquire::http::Pipeline-Depth=0 \
      -o Acquire::http::Timeout=30 \
      update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get \
      -o Acquire::AllowInsecureRepositories=false \
      -o Acquire::AllowDowngradeToInsecureRepositories=false \
      -o Acquire::Retries=5 \
      -o Acquire::http::Pipeline-Depth=0 \
      -o Acquire::http::Timeout=30 \
      install -y --no-install-recommends \
      build-essential \
      gcc-aarch64-linux-gnu \
      binutils-aarch64-linux-gnu \
      bzip2 ca-certificates curl dos2unix gpg gpgv python3 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /out \
 && dpkg-query -W -f='${Package}:${Architecture}=${Version}\n' | LC_ALL=C sort > /out/toolchain.lock \
 && echo "=== Toolchain versions ===" \
 && gcc --version | head -n 1 \
 && ld --version | head -n 1 \
 && aarch64-linux-gnu-gcc --version | head -n 1 \
 && aarch64-linux-gnu-ld --version | head -n 1

WORKDIR /build

COPY pjones.asc \
     omarchy-root.der \
     data/sbat.omarchy.csv \
     sbatlevel.expected.txt \
     ./
COPY scripts/verify_and_sbom.py \
     scripts/sbom_builder.py \
     ./scripts/

ARG SHIM_VERSION=16.1
ARG SHIM_SHA256=46319cd228d8f2c06c744241c0f342412329a7c630436fce7f82cf6936b1d603
ARG SHIM_SHA512=ca5f80e82f3b80b622028f03ef23105c98ee1b6a25f52a59c823080a3202dd4b9962266489296e99f955eb92e36ce13e0b1d57f688350006bba45f2718f159fb
ARG SHIM_PGP_FPR=B00B48BC731AA8840FED9FB0EED266B70F4FEF10
ARG SHIM_PGP_SUBKEY=02093E0D19DDE0F7DFFBB53C1FD3F540256A1372
ARG SBAT_AUTOMATIC_DATE=2025051000

# Pin every local input by SHA-256 so build context tampering fails closed.
ARG PJONES_ASC_SHA256=10e5c80541b2af223f314510963e2e28fb3add5e3b188e68c7e17b7181e92eda
ARG VENDOR_CERT_SHA256=b9b3aef73dd1b80336f2ecd768a96d7697decbc1e22e23c6f9311c069c997307
ARG SBAT_CSV_SHA256=d5476f20fdd983a6f780a955c59b6bce3e914825bf27bfaa6a42ac54261d2197
ARG SBATLEVEL_SHA256=6043ad60f0b689bbb1cc387a0f12fef9346961b86dddfe1d454dbc9c5ee1072f
ARG VERIFY_SCRIPT_SHA256=f61f09cb6580dcb6c53342d792e6fdb241b4d5a3580306744ca065124d35d829
ARG SBOM_BUILDER_SHA256=b907458382265e605e350815016e83527776fb85297b566c5fc457f90dcc110a

RUN set -eu \
 && printf '=== [%s] Verifying inputs and fetching shim %s ===\n' "$(date -R)" "${SHIM_VERSION}" \
 && printf '%s  %s\n' \
      "${PJONES_ASC_SHA256}" pjones.asc \
      "${VENDOR_CERT_SHA256}" omarchy-root.der \
      "${SBAT_CSV_SHA256}" sbat.omarchy.csv \
      "${SBATLEVEL_SHA256}" sbatlevel.expected.txt \
      "${VERIFY_SCRIPT_SHA256}" scripts/verify_and_sbom.py \
      "${SBOM_BUILDER_SHA256}" scripts/sbom_builder.py \
    | sha256sum -c - \
 && curl -fsSL --retry 5 --retry-all-errors \
      -O "https://github.com/rhboot/shim/releases/download/${SHIM_VERSION}/shim-${SHIM_VERSION}.tar.bz2" \
      -O "https://github.com/rhboot/shim/releases/download/${SHIM_VERSION}/shim-${SHIM_VERSION}.tar.bz2.asc" \
 && echo "${SHIM_SHA256}  shim-${SHIM_VERSION}.tar.bz2" | sha256sum -c - \
 && echo "${SHIM_SHA512}  shim-${SHIM_VERSION}.tar.bz2" | sha512sum -c - \
 && gpg --batch --dearmor < pjones.asc > pjones.gpg \
 && gpgv --status-fd 1 --keyring ./pjones.gpg \
      "shim-${SHIM_VERSION}.tar.bz2.asc" "shim-${SHIM_VERSION}.tar.bz2" > gpgv.status \
 && grep -Eq "^\[GNUPG:\] VALIDSIG ${SHIM_PGP_SUBKEY} .* ${SHIM_PGP_FPR}$" gpgv.status \
 && tar -xjf "shim-${SHIM_VERSION}.tar.bz2" && mv "shim-${SHIM_VERSION}" shim-x86_64 \
 && tar -xjf "shim-${SHIM_VERSION}.tar.bz2" && mv "shim-${SHIM_VERSION}" shim-aarch64 \
 && cp sbat.omarchy.csv shim-x86_64/data/ \
 && cp sbat.omarchy.csv shim-aarch64/data/

# Serial make (-j1) avoids upstream shim 16.1 gnu-efi parallel build races (#643/#699).
# DEFAULT_LOADER resolves relative to shim's ESP directory to systemd-bootx64.efi or systemd-bootaa64.efi.
# POST_PROCESS_PE_FLAGS="-n -x" sets NX_COMPAT and fails closed on NX violations.
# ENABLE_CODESIGN_EKU is intentionally left unset (upstream default).
RUN set -eu \
 && printf '=== [%s] Building shim %s (x86_64) ===\n' "$(date -R)" "${SHIM_VERSION}" \
 && cd /build/shim-x86_64 \
 && make -j1 ARCH=x86_64 \
      VENDOR_CERT_FILE=/build/omarchy-root.der \
      DEFAULT_LOADER='\\\\systemd-bootx64.efi' \
      POST_PROCESS_PE_FLAGS="-n -x" \
      SBAT_AUTOMATIC_DATE="${SBAT_AUTOMATIC_DATE}" \
      OSLABEL=Omarchy \
      shimx64.efi mmx64.efi fbx64.efi BOOTX64.CSV \
 && cp shimx64.efi mmx64.efi fbx64.efi BOOTX64.CSV /out/

RUN set -eu \
 && printf '=== [%s] Building shim %s (aarch64) ===\n' "$(date -R)" "${SHIM_VERSION}" \
 && cd /build/shim-aarch64 \
 && make -j1 ARCH=aarch64 CROSS_COMPILE=aarch64-linux-gnu- \
      VENDOR_CERT_FILE=/build/omarchy-root.der \
      DEFAULT_LOADER='\\\\systemd-bootaa64.efi' \
      POST_PROCESS_PE_FLAGS="-n -x" \
      SBAT_AUTOMATIC_DATE="${SBAT_AUTOMATIC_DATE}" \
      OSLABEL=Omarchy \
      shimaa64.efi mmaa64.efi fbaa64.efi BOOTAA64.CSV \
 && cp shimaa64.efi mmaa64.efi fbaa64.efi BOOTAA64.CSV /out/

# Fail-closed verification of PE headers, NX_COMPAT, no W+X sections, .sbat,
# .sbatlevel, .vendor_cert, DEFAULT_LOADER, BOOTX64.CSV, and BOOTAA64.CSV, plus deterministic SPDX 2.3 SBOM.
RUN set -eu \
 && printf '=== [%s] Running PE/SBAT verification and SBOM generation ===\n' "$(date -R)" \
 && python3 -m scripts.verify_and_sbom \
      --out-dir /out \
      --vendor-cert /build/omarchy-root.der \
      --sbat-csv /build/sbat.omarchy.csv \
      --sbatlevel-expected /build/sbatlevel.expected.txt \
      --toolchain-lock /out/toolchain.lock \
      --base-image-ref "${BASE_IMAGE}@${BASE_IMAGE_DIGEST}" \
      --base-image-digest "${BASE_IMAGE_DIGEST}" \
      --debian-snapshot "${DEBIAN_SNAPSHOT}" \
      --shim-version "${SHIM_VERSION}" \
      --shim-sha256 "${SHIM_SHA256}" \
      --shim-sha512 "${SHIM_SHA512}" \
      --shim-pgp-fpr "${SHIM_PGP_FPR}" \
      --shim-pgp-subkey "${SHIM_PGP_SUBKEY}" \
      --sbat-automatic-date "${SBAT_AUTOMATIC_DATE}"

FROM scratch AS artifacts
COPY --from=build /out/ /

FROM build AS verify
COPY SHA256SUMS toolchain.lock sbom.spdx.json \
     shimx64.efi mmx64.efi fbx64.efi BOOTX64.CSV \
     shimaa64.efi mmaa64.efi fbaa64.efi BOOTAA64.CSV \
     /build/submitted/
RUN set -eu \
 && printf '=== [%s] Verifying reproducibility against submitted artifacts ===\n' "$(date -R)" \
 && echo "=== Submitted artifact SHA-256 checksums ===" \
 && (cd /build/submitted && sha256sum \
      shimx64.efi mmx64.efi fbx64.efi BOOTX64.CSV \
      shimaa64.efi mmaa64.efi fbaa64.efi BOOTAA64.CSV \
      toolchain.lock sbom.spdx.json) \
 && echo "=== Newly built artifact SHA-256 checksums ===" \
 && (cd /out && sha256sum \
      shimx64.efi mmx64.efi fbx64.efi BOOTX64.CSV \
      shimaa64.efi mmaa64.efi fbaa64.efi BOOTAA64.CSV \
      toolchain.lock sbom.spdx.json) \
 && echo "=== Verifying SHA256SUMS covers all 10 expected artifacts ===" \
 && printf '%s\n' \
      BOOTAA64.CSV BOOTX64.CSV fbaa64.efi fbx64.efi mmaa64.efi mmx64.efi \
      sbom.spdx.json shimaa64.efi shimx64.efi toolchain.lock \
    > /tmp/expected-manifest.txt \
 && awk '{print $2}' /build/submitted/SHA256SUMS | LC_ALL=C sort \
    | diff -u /tmp/expected-manifest.txt - \
 && rm -f /tmp/expected-manifest.txt \
 && echo "=== Verifying exact byte-for-byte identity (binaries, CSVs, toolchain.lock, SBOM) ===" \
 && diff -u /build/submitted/toolchain.lock /out/toolchain.lock \
 && diff -u /build/submitted/sbom.spdx.json /out/sbom.spdx.json \
 && for f in shimx64.efi mmx64.efi fbx64.efi BOOTX64.CSV shimaa64.efi mmaa64.efi fbaa64.efi BOOTAA64.CSV; do \
      cmp "/build/submitted/${f}" "/out/${f}" || exit 1; \
    done \
 && echo "=== Verifying SHA256SUMS (submitted) ===" \
 && (cd /build/submitted && sha256sum -c SHA256SUMS) \
 && echo "=== Verifying SHA256SUMS (newly built) ===" \
 && (cd /out && sha256sum -c /build/submitted/SHA256SUMS) \
 && printf '=== [%s] ALL CHECKS PASSED: bit-for-bit reproducible ===\n' "$(date -R)"
