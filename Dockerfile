# Reproducible build of Omarchy shim 16.1 for x86_64 and aarch64.
#
# Verify submitted binaries (Docker or Podman):
#   docker build --no-cache --progress=plain -t omarchy-shim .
#   podman build --no-cache -t omarchy-shim .
#
# Cut fresh binaries when updating shim, CA, or SBAT:
#   docker build --no-cache --target build -t omarchy-shim-build .
#   id=$(docker create omarchy-shim-build)
#   docker cp "$id":/out/. ./
#   docker rm "$id"
#
# Single-arch linux/amd64 digest of debian:trixie (2026-11-23) with a fully
# qualified registry name so Docker, Podman, and arm64 hosts get the same toolchain.
FROM --platform=linux/amd64 docker.io/library/debian:trixie@sha256:1c2fd3096624441883bc13fd646c376664b3ee8a990fde0f6246e567349512e9 AS build

# Root CA notBefore (2026-11-24T12:13:50Z). Forces UNAME=buildhost in shim Makefile.
ENV SOURCE_DATE_EPOCH=1795522430

RUN rm -f /etc/apt/sources.list.d/* \
 && echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261124T000000Z trixie main" > /etc/apt/sources.list \
 && apt-get -o Acquire::Retries=5 -o Acquire::http::Pipeline-Depth=0 -o Acquire::http::Timeout=30 update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get \
      -o Acquire::Retries=5 -o Acquire::http::Pipeline-Depth=0 -o Acquire::http::Timeout=30 \
      install -y --no-install-recommends \
      build-essential \
      gcc-aarch64-linux-gnu \
      binutils-aarch64-linux-gnu \
      bzip2 ca-certificates curl dos2unix gpg gpgv \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY pjones.asc omarchy-root.der data/sbat.omarchy.csv ./

ARG SHIM_VERSION=16.1
ARG SHIM_SHA256=46319cd228d8f2c06c744241c0f342412329a7c630436fce7f82cf6936b1d603
ARG SHIM_SHA512=ca5f80e82f3b80b622028f03ef23105c98ee1b6a25f52a59c823080a3202dd4b9962266489296e99f955eb92e36ce13e0b1d57f688350006bba45f2718f159fb
ARG SHIM_PGP_FPR=B00B48BC731AA8840FED9FB0EED266B70F4FEF10

RUN set -eu \
 && curl -fsSL --retry 5 --retry-all-errors \
      -O "https://github.com/rhboot/shim/releases/download/${SHIM_VERSION}/shim-${SHIM_VERSION}.tar.bz2" \
      -O "https://github.com/rhboot/shim/releases/download/${SHIM_VERSION}/shim-${SHIM_VERSION}.tar.bz2.asc" \
 && echo "${SHIM_SHA256}  shim-${SHIM_VERSION}.tar.bz2" | sha256sum -c - \
 && echo "${SHIM_SHA512}  shim-${SHIM_VERSION}.tar.bz2" | sha512sum -c - \
 && gpg --batch --dearmor < pjones.asc > pjones.gpg \
 && gpgv --status-fd 1 --keyring ./pjones.gpg \
      "shim-${SHIM_VERSION}.tar.bz2.asc" "shim-${SHIM_VERSION}.tar.bz2" > gpgv.status \
 && grep -Eq "^\[GNUPG:\] VALIDSIG [0-9A-F]{40} .* ${SHIM_PGP_FPR}$" gpgv.status \
 && tar -xjf "shim-${SHIM_VERSION}.tar.bz2" && mv "shim-${SHIM_VERSION}" shim-x86_64 \
 && tar -xjf "shim-${SHIM_VERSION}.tar.bz2" && mv "shim-${SHIM_VERSION}" shim-aarch64 \
 && cp sbat.omarchy.csv shim-x86_64/data/ \
 && cp sbat.omarchy.csv shim-aarch64/data/ \
 && mkdir -p /out

# Serial make (-j1) avoids upstream shim 16.1 gnu-efi parallel races (#643/#699).
# DEFAULT_LOADER resolves relative to shim's ESP directory to systemd-boot{x64,aa64}.efi.
# POST_PROCESS_PE_FLAGS="-n -x" sets NX_COMPAT and fails on NX violations.
RUN set -eu \
 && cd /build/shim-x86_64 \
 && make -j1 ARCH=x86_64 \
      VENDOR_CERT_FILE=/build/omarchy-root.der \
      DEFAULT_LOADER='\\\\systemd-bootx64.efi' \
      POST_PROCESS_PE_FLAGS="-n -x" \
      ENABLE_CODESIGN_EKU=1 \
      SBAT_AUTOMATIC_DATE=2025051000 \
      shimx64.efi mmx64.efi fbx64.efi \
 && cp shimx64.efi mmx64.efi fbx64.efi /out/

RUN set -eu \
 && cd /build/shim-aarch64 \
 && make -j1 ARCH=aarch64 CROSS_COMPILE=aarch64-linux-gnu- \
      VENDOR_CERT_FILE=/build/omarchy-root.der \
      DEFAULT_LOADER='\\\\systemd-bootaa64.efi' \
      POST_PROCESS_PE_FLAGS="-n -x" \
      ENABLE_CODESIGN_EKU=1 \
      SBAT_AUTOMATIC_DATE=2025051000 \
      shimaa64.efi mmaa64.efi fbaa64.efi \
 && cp shimaa64.efi mmaa64.efi fbaa64.efi /out/

FROM build AS verify
COPY SHA256SUMS shimx64.efi mmx64.efi fbx64.efi shimaa64.efi mmaa64.efi fbaa64.efi /build/submitted/
RUN (cd /build/submitted && sha256sum -c SHA256SUMS) \
 && (cd /out && sha256sum -c /build/submitted/SHA256SUMS)
