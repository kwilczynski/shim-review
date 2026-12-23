"""Deterministic SPDX 2.3 SBOM builder for Omarchy's shim 16.1 container build."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from urllib.parse import quote

BASE_IMAGE_SPDX_ID = "SPDXRef-BaseImage-debian-trixie"
BUILD_ENV_SPDX_ID = "SPDXRef-BuildEnv-debian-trixie"
SHIM_SOURCE_SPDX_ID = "SPDXRef-Source-shim"
BUNDLED_OPENSSL_SPDX_ID = "SPDXRef-Bundled-openssl"
BUNDLED_GNUEFI_SPDX_ID = "SPDXRef-Bundled-gnu-efi"
VENDOR_CERT_SPDX_ID = "SPDXRef-Input-omarchy-root-der"
VENDOR_SBAT_SPDX_ID = "SPDXRef-Input-sbat-omarchy-csv"

SHIM_LICENSE_EXPRESSION = (
    "BSD-2-Clause AND BSD-2-Clause-Patent AND BSD-3-Clause AND OpenSSL"
)
BUNDLED_OPENSSL_VERSION = "1.0.2k"
BUNDLED_GNUEFI_VERSION = "3.0.12"


@dataclass(frozen=True)
class SbomInputs:
    """Resolved input files and metadata included in the SPDX document."""

    vendor_cert_der: bytes
    certificate_metadata: str
    sbat_csv_bytes: bytes
    vendor_sbat_lines: list[str]
    toolchain_lines: list[str]
    toolchain_lock_sha256: str


def _sha256_bytes(payload: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of payload."""
    return hashlib.sha256(payload).hexdigest()


def spdx_id(prefix: str, value: str) -> str:
    """Return a valid SPDX identifier derived from prefix and value."""
    cleaned = re.sub(r"[^A-Za-z0-9.-]+", "-", value).strip("-")
    return f"SPDXRef-{prefix}-{cleaned}"


def _spdx_relationship(source_id: str, rel_type: str, target_id: str) -> dict:
    """Return one SPDX 2.3 relationship dictionary."""
    return {
        "spdxElementId": source_id,
        "relationshipType": rel_type,
        "relatedSpdxElement": target_id,
    }


def _spdx_package(
    element_id: str,
    name: str,
    version: str,
    supplier: str,
    **extra_fields: object,
) -> dict:
    """Build one SPDX 2.3 package dictionary with optional sha256/purl/license."""
    sha256_value = extra_fields.pop("sha256", None)
    purl_value = extra_fields.pop("purl", None)
    license_value = extra_fields.pop("license_expr", None)
    package: dict[str, object] = {
        "SPDXID": element_id,
        "name": name,
        "versionInfo": version,
        "downloadLocation": extra_fields.pop("downloadLocation", "NOASSERTION"),
        "filesAnalyzed": False,
        "supplier": supplier,
    }
    if license_value is not None:
        package["licenseConcluded"] = license_value
        package["licenseDeclared"] = license_value
    if sha256_value is not None:
        package["checksums"] = [{"algorithm": "SHA256", "checksumValue": sha256_value}]
    if purl_value is not None:
        package["externalRefs"] = [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl_value,
            }
        ]
    package.update(extra_fields)
    return package


def _build_input_packages(
    cli_args: argparse.Namespace, sbom_inputs: SbomInputs
) -> tuple[list[dict], list[dict]]:
    """Build SPDX packages and relationships for base image, build env, and inputs."""
    base_digest = cli_args.base_image_digest
    base_purl = (
        f"pkg:oci/debian@{quote(base_digest, safe=':')}"
        f"?arch=amd64&repository_url={quote('docker.io/library/debian', safe='')}"
    )
    shim_url = (
        "https://github.com/rhboot/shim/releases/download/"
        f"{cli_args.shim_version}/shim-{cli_args.shim_version}.tar.bz2"
    )
    bundled_components = [
        (
            BUNDLED_OPENSSL_SPDX_ID,
            "openssl",
            BUNDLED_OPENSSL_VERSION,
            "Organization: OpenSSL Project",
            "OpenSSL",
            "Cryptlib/OpenSSL",
        ),
        (
            BUNDLED_GNUEFI_SPDX_ID,
            "gnu-efi",
            BUNDLED_GNUEFI_VERSION,
            "Organization: gnu-efi",
            "BSD-3-Clause",
            "gnu-efi/",
        ),
    ]
    packages = [
        _spdx_package(
            BASE_IMAGE_SPDX_ID,
            "debian:trixie",
            base_digest,
            "Organization: Debian Project",
            downloadLocation=f"oci://{cli_args.base_image_ref}",
            sha256=base_digest.split(":", 1)[-1],
            purl=base_purl,
            comment="Digest-pinned base OCI image (linux/amd64).",
        ),
        _spdx_package(
            BUILD_ENV_SPDX_ID,
            "omarchy-shim-build-env",
            cli_args.debian_snapshot,
            "Organization: Omacom Foundation",
            sha256=sbom_inputs.toolchain_lock_sha256,
            comment=(
                "Container build environment derived from debian:trixie with "
                f"frozen APT snapshot {cli_args.debian_snapshot} locked in "
                "toolchain.lock."
            ),
        ),
        _spdx_package(
            SHIM_SOURCE_SPDX_ID,
            "shim",
            cli_args.shim_version,
            "Organization: rhboot",
            downloadLocation=shim_url,
            license_expr=SHIM_LICENSE_EXPRESSION,
            checksums=[
                {"algorithm": "SHA256", "checksumValue": cli_args.shim_sha256},
                {"algorithm": "SHA512", "checksumValue": cli_args.shim_sha512},
            ],
            comment=(
                "PGP signature verified via gpgv against pjones.asc: "
                f"subkey={cli_args.shim_pgp_subkey}, primary={cli_args.shim_pgp_fpr}"
            ),
        ),
        *[
            _spdx_package(
                element_id,
                name,
                version,
                supplier,
                downloadLocation=shim_url,
                license_expr=license_expr,
                comment=(
                    f"Bundled under {subdir} in upstream "
                    f"shim-{cli_args.shim_version}.tar.bz2."
                ),
            )
            for element_id, name, version, supplier, license_expr, subdir in bundled_components
        ],
        _spdx_package(
            VENDOR_CERT_SPDX_ID,
            "omarchy-root.der",
            "2026-11-24",
            "Organization: Omacom Foundation",
            sha256=_sha256_bytes(sbom_inputs.vendor_cert_der),
            comment=(
                "Embedded Secure Boot CA certificate (DER): "
                + "; ".join(sbom_inputs.certificate_metadata.splitlines())
            ),
        ),
        _spdx_package(
            VENDOR_SBAT_SPDX_ID,
            "data/sbat.omarchy.csv",
            "1",
            "Organization: Omacom Foundation",
            sha256=_sha256_bytes(sbom_inputs.sbat_csv_bytes),
            comment="; ".join(sbom_inputs.vendor_sbat_lines),
        ),
    ]
    relationships = [
        _spdx_relationship(BUILD_ENV_SPDX_ID, "GENERATED_FROM", BASE_IMAGE_SPDX_ID),
        _spdx_relationship(SHIM_SOURCE_SPDX_ID, "CONTAINS", BUNDLED_OPENSSL_SPDX_ID),
        _spdx_relationship(SHIM_SOURCE_SPDX_ID, "CONTAINS", BUNDLED_GNUEFI_SPDX_ID),
    ]
    return packages, relationships


def _build_toolchain_entries(
    debian_snapshot: str, toolchain_lines: list[str]
) -> tuple[list[dict], list[dict]]:
    """Build SPDX packages and CONTAINS relationships for the build environment."""
    packages: list[dict] = []
    relationships: list[dict] = []
    snapshot_url = f"http://snapshot.debian.org/archive/debian/{debian_snapshot}/"
    for lock_entry in toolchain_lines:
        package_and_arch, package_version = lock_entry.split("=", 1)
        package_name, package_arch = package_and_arch.split(":", 1)
        package_spdx_id = spdx_id("DebPkg", f"{package_name}-{package_arch}")
        purl = (
            f"pkg:deb/debian/{quote(package_name, safe='')}@"
            f"{quote(package_version, safe='')}?arch={quote(package_arch, safe='')}"
        )
        packages.append(
            _spdx_package(
                package_spdx_id,
                package_name,
                package_version,
                "Organization: Debian Project",
                downloadLocation=snapshot_url,
                purl=purl,
            )
        )
        relationships.append(
            _spdx_relationship(BUILD_ENV_SPDX_ID, "CONTAINS", package_spdx_id)
        )
    return packages, relationships


def _build_artifact_entries(
    shim_version: str, artifact_records: list[dict]
) -> tuple[list[dict], list[dict]]:
    """Build SPDX package entries and relationships for built artifacts."""
    packages: list[dict] = []
    relationships: list[dict] = []
    for artifact_record in artifact_records:
        artifact_spdx_id = spdx_id("Artifact", artifact_record["name"])
        comment_parts = [
            f"arch={artifact_record['arch']}",
            f"role={artifact_record['role']}",
            f"size={artifact_record['size']}",
        ]
        if "authenticode_sha256" in artifact_record:
            comment_parts.extend(
                [
                    f"authenticode_sha256={artifact_record['authenticode_sha256']}",
                    f"machine={artifact_record['machine']}",
                    f"dll_characteristics={artifact_record['dll_characteristics']}",
                    "sbat=" + " | ".join(artifact_record["sbat"]),
                ]
            )
            if artifact_record.get("default_loader"):
                comment_parts.append(
                    f"default_loader={artifact_record['default_loader']}"
                )
        elif "content" in artifact_record:
            comment_parts.append(f"ucs2le_content={artifact_record['content']}")

        artifact_license = (
            SHIM_LICENSE_EXPRESSION
            if artifact_record["role"] in ("shim", "mokmanager", "fallback")
            else "BSD-2-Clause"
        )
        packages.append(
            _spdx_package(
                artifact_spdx_id,
                artifact_record["name"],
                f"{shim_version}-omarchy1",
                "Organization: Omacom Foundation",
                license_expr=artifact_license,
                sha256=artifact_record["sha256"],
                comment="; ".join(comment_parts),
            )
        )
        relationships.extend(
            [
                _spdx_relationship("SPDXRef-DOCUMENT", "DESCRIBES", artifact_spdx_id),
                _spdx_relationship(
                    artifact_spdx_id, "GENERATED_FROM", SHIM_SOURCE_SPDX_ID
                ),
                _spdx_relationship(
                    BUILD_ENV_SPDX_ID, "BUILD_TOOL_OF", artifact_spdx_id
                ),
            ]
        )
        if artifact_record["role"] in ("shim", "mokmanager", "fallback"):
            relationships.append(
                _spdx_relationship(artifact_spdx_id, "CONTAINS", VENDOR_SBAT_SPDX_ID)
            )
        if artifact_record["role"] == "shim":
            relationships.append(
                _spdx_relationship(artifact_spdx_id, "CONTAINS", VENDOR_CERT_SPDX_ID)
            )
    return packages, relationships


def build_sbom_document(
    cli_args: argparse.Namespace,
    artifact_records: list[dict],
    sbom_inputs: SbomInputs,
    source_date_epoch: int,
) -> dict:
    """Assemble the deterministic SPDX 2.3 JSON document."""
    created_timestamp = datetime.fromtimestamp(
        source_date_epoch, tz=timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    input_packages, input_relationships = _build_input_packages(cli_args, sbom_inputs)
    toolchain_packages, toolchain_relationships = _build_toolchain_entries(
        cli_args.debian_snapshot, sbom_inputs.toolchain_lines
    )
    artifact_packages, artifact_relationships = _build_artifact_entries(
        cli_args.shim_version, artifact_records
    )
    namespace_digest = _sha256_bytes(
        json.dumps(
            {
                "base_image_digest": cli_args.base_image_digest,
                "debian_snapshot": cli_args.debian_snapshot,
                "shim_sha256": cli_args.shim_sha256,
                "vendor_cert_sha256": _sha256_bytes(sbom_inputs.vendor_cert_der),
                "sbat_csv_sha256": _sha256_bytes(sbom_inputs.sbat_csv_bytes),
                "toolchain_lock_sha256": sbom_inputs.toolchain_lock_sha256,
                "artifacts": [
                    (record["name"], record["sha256"]) for record in artifact_records
                ],
            },
            sort_keys=True,
        ).encode("utf-8")
    )[:16]
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"omarchy-shim-{cli_args.shim_version}-x86_64-aarch64",
        "documentNamespace": (
            f"https://omarchy.org/spdx/shim-{cli_args.shim_version}"
            f"-omarchy-{cli_args.debian_snapshot}-{namespace_digest}"
        ),
        "creationInfo": {
            "created": created_timestamp,
            "creators": [
                "Organization: Omacom Foundation",
                "Tool: omarchy-shim-verify-and-sbom-1.0",
            ],
            "licenseListVersion": "3.25",
        },
        "comment": (
            f"Deterministic build BOM for Omarchy shim {cli_args.shim_version} "
            "(x86_64 and aarch64). Flags: POST_PROCESS_PE_FLAGS='-n -x', "
            f"SBAT_AUTOMATIC_DATE={cli_args.sbat_automatic_date}, "
            "ENABLE_CODESIGN_EKU=off, OSLABEL=Omarchy, "
            f"SOURCE_DATE_EPOCH={source_date_epoch}."
        ),
        "packages": input_packages + toolchain_packages + artifact_packages,
        "relationships": (
            input_relationships + toolchain_relationships + artifact_relationships
        ),
    }
