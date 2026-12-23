#!/usr/bin/env python3
"""Fail-closed PE/SBAT/cert verifier and deterministic SPDX 2.3 SBOM generator
for Omarchy's shim 16.1 x86_64 and aarch64 reproducible container build.

Uses Python standard library only so no extra runtime packages are needed.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

LOGGER = logging.getLogger(__name__)

PE_MACHINES = {
    "x86_64": 0x8664,
    "aarch64": 0xAA64,
}
NX_COMPAT_BIT = 0x0100
SECTION_MEM_EXECUTE = 0x20000000
SECTION_MEM_WRITE = 0x80000000

BASE_IMAGE_SPDX_ID = "SPDXRef-BaseImage-debian-trixie"
SHIM_SOURCE_SPDX_ID = "SPDXRef-Source-shim"
VENDOR_CERT_SPDX_ID = "SPDXRef-Input-omarchy-root-der"
VENDOR_SBAT_SPDX_ID = "SPDXRef-Input-sbat-omarchy-csv"

EXPECTED_SBAT_HEADER = [
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md",
    "shim,4,UEFI shim,shim,1,https://github.com/rhboot/shim",
]


@dataclass(frozen=True)
class PeLayout:
    """Offsets and header fields extracted from a PE32+ image."""

    machine: int
    dll_characteristics: int
    size_of_headers: int
    checksum_offset: int
    security_directory_offset: int
    security_table_offset: int
    security_table_size: int


@dataclass(frozen=True)
class PeArtifactSpec:
    """Expected properties for one built EFI binary."""

    name: str
    architecture: str
    role: str
    expected_loader: str | None


@dataclass(frozen=True)
class VerificationContext:
    """Shared reference inputs for PE and CSV artifact checks."""

    output_dir: Path
    vendor_cert_name: str
    vendor_cert_der: bytes
    expected_sbat: list[str]
    expected_sbatlevel: str


@dataclass(frozen=True)
class SbomInputs:
    """Resolved input files and metadata included in the SPDX document."""

    vendor_cert_der: bytes
    certificate_metadata: str
    sbat_csv_bytes: bytes
    vendor_sbat_lines: list[str]
    toolchain_lines: list[str]


ARTIFACTS = [
    PeArtifactSpec("shimx64.efi", "x86_64", "shim", r"\\systemd-bootx64.efi"),
    PeArtifactSpec("mmx64.efi", "x86_64", "mokmanager", None),
    PeArtifactSpec("fbx64.efi", "x86_64", "fallback", None),
    PeArtifactSpec("shimaa64.efi", "aarch64", "shim", r"\\systemd-bootaa64.efi"),
    PeArtifactSpec("mmaa64.efi", "aarch64", "mokmanager", None),
    PeArtifactSpec("fbaa64.efi", "aarch64", "fallback", None),
]

CSV_ARTIFACTS = [
    (
        "BOOTX64.CSV",
        "x86_64",
        "shimx64.efi,Omarchy,,This is the boot entry for Omarchy",
    ),
    (
        "BOOTAA64.CSV",
        "aarch64",
        "shimaa64.efi,Omarchy,,This is the boot entry for Omarchy",
    ),
]


def configure_logging() -> None:
    """Configure UTC ISO-8601 timestamped logging to stdout."""
    handler = logging.StreamHandler(sys.stdout)
    formatter = logging.Formatter(
        fmt="%(asctime)sZ %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    formatter.converter = time.gmtime
    handler.setFormatter(formatter)
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(logging.INFO)


def sha256_bytes(payload: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of payload."""
    return hashlib.sha256(payload).hexdigest()


def sha256_file(file_path: Path) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a file."""
    return sha256_bytes(file_path.read_bytes())


def _parse_pe_header(image_bytes: bytes) -> tuple[PeLayout, int, int, int]:
    """Parse DOS, COFF, and PE32+ optional headers."""
    if len(image_bytes) < 0x40 or image_bytes[:2] != b"MZ":
        raise ValueError("missing MZ header")
    pe_header_offset = struct.unpack_from("<I", image_bytes, 0x3C)[0]
    if (
        pe_header_offset < 0x40
        or pe_header_offset + 24 > len(image_bytes)
        or image_bytes[pe_header_offset : pe_header_offset + 4] != b"PE\x00\x00"
    ):
        raise ValueError("invalid PE header")
    machine, section_count = struct.unpack_from(
        "<HH", image_bytes, pe_header_offset + 4
    )
    symbol_table_offset, symbol_count = struct.unpack_from(
        "<II", image_bytes, pe_header_offset + 12
    )
    string_table_offset = (
        symbol_table_offset + symbol_count * 18 if symbol_table_offset else 0
    )
    optional_header_size = struct.unpack_from("<H", image_bytes, pe_header_offset + 20)[
        0
    ]
    optional_header_offset = pe_header_offset + 24
    if optional_header_size < 152 or (
        optional_header_offset + optional_header_size > len(image_bytes)
    ):
        raise ValueError("PE optional header too small")
    optional_magic = struct.unpack_from("<H", image_bytes, optional_header_offset)[0]
    if optional_magic != 0x020B:
        raise ValueError(
            f"unexpected optional header magic 0x{optional_magic:04x} "
            "(expected PE32+ 0x020b)"
        )
    data_directory_count = struct.unpack_from(
        "<I", image_bytes, optional_header_offset + 108
    )[0]
    if data_directory_count <= 4:
        raise ValueError("missing Security DataDirectory slot")
    security_directory_offset = optional_header_offset + 112 + 4 * 8
    security_table_offset, security_table_size = struct.unpack_from(
        "<II", image_bytes, security_directory_offset
    )
    layout = PeLayout(
        machine=machine,
        dll_characteristics=struct.unpack_from(
            "<H", image_bytes, optional_header_offset + 70
        )[0],
        size_of_headers=struct.unpack_from(
            "<I", image_bytes, optional_header_offset + 60
        )[0],
        checksum_offset=optional_header_offset + 64,
        security_directory_offset=security_directory_offset,
        security_table_offset=security_table_offset,
        security_table_size=security_table_size,
    )
    return (
        layout,
        optional_header_offset + optional_header_size,
        section_count,
        string_table_offset,
    )


def _decode_section_name(
    image_bytes: bytes, raw_name: bytes, string_table_offset: int
) -> str:
    """Decode an 8-byte COFF section name or /NNN string-table reference."""
    section_name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
    if (
        section_name.startswith("/")
        and string_table_offset
        and section_name[1:].isdigit()
    ):
        string_offset = string_table_offset + int(section_name[1:])
        if string_offset < len(image_bytes):
            return (
                image_bytes[string_offset:]
                .split(b"\x00", 1)[0]
                .decode("ascii", "replace")
            )
    return section_name


def _parse_pe_sections(
    image_bytes: bytes,
    section_table_offset: int,
    section_count: int,
    string_table_offset: int,
) -> tuple[dict[str, dict], list[tuple[int, int]]]:
    """Parse the PE section table and resolve COFF long section names."""
    sections: dict[str, dict] = {}
    section_spans: list[tuple[int, int]] = []
    for section_index in range(section_count):
        header_offset = section_table_offset + section_index * 40
        if header_offset + 40 > len(image_bytes):
            raise ValueError("PE section table extends past EOF")
        section_name = _decode_section_name(
            image_bytes,
            image_bytes[header_offset : header_offset + 8],
            string_table_offset,
        )
        virtual_size, virtual_address, raw_data_size, raw_data_offset = (
            struct.unpack_from("<IIII", image_bytes, header_offset + 8)
        )
        characteristics = struct.unpack_from("<I", image_bytes, header_offset + 36)[0]
        if raw_data_offset + raw_data_size > len(image_bytes):
            raise ValueError(f"section {section_name!r} extends past EOF")
        sections[section_name] = {
            "virtual_size": virtual_size,
            "virtual_address": virtual_address,
            "raw_data_size": raw_data_size,
            "raw_data_offset": raw_data_offset,
            "characteristics": characteristics,
            "data": image_bytes[raw_data_offset : raw_data_offset + raw_data_size],
        }
        if raw_data_size:
            section_spans.append((raw_data_offset, raw_data_size))
    return sections, section_spans


def _pe_authenticode_sha256(
    image_bytes: bytes, layout: PeLayout, section_spans: list[tuple[int, int]]
) -> str:
    """Compute the Authenticode PE SHA-256 digest with 8-byte tail alignment."""
    # Standard PE Authenticode SHA-256 digest (Microsoft Authenticode PE spec /
    # sbsign): unsigned PEs are zero-padded to an 8-byte boundary before
    # WIN_CERTIFICATE is appended.
    digest = hashlib.sha256()
    digest.update(image_bytes[: layout.checksum_offset])
    digest.update(
        image_bytes[layout.checksum_offset + 4 : layout.security_directory_offset]
    )
    digest.update(
        image_bytes[layout.security_directory_offset + 8 : layout.size_of_headers]
    )
    hashed_end_offset = layout.size_of_headers
    for span_offset, span_size in sorted(section_spans):
        if span_offset < hashed_end_offset:
            raise ValueError(
                f"overlapping PE section at 0x{span_offset:x} < "
                f"0x{hashed_end_offset:x}"
            )
        digest.update(image_bytes[span_offset : span_offset + span_size])
        hashed_end_offset = span_offset + span_size
    signed_content_end = (
        len(image_bytes) - layout.security_table_size
        if layout.security_table_size
        else len(image_bytes)
    )
    if signed_content_end > hashed_end_offset:
        digest.update(image_bytes[hashed_end_offset:signed_content_end])
    if signed_content_end % 8:
        digest.update(b"\x00" * (8 - (signed_content_end % 8)))
    return digest.hexdigest()


def parse_pe64(image_bytes: bytes) -> dict:
    """Parse a PE32+ binary and return metadata, sections, and Authenticode hash."""
    layout, section_table_offset, section_count, string_table_offset = _parse_pe_header(
        image_bytes
    )
    sections, section_spans = _parse_pe_sections(
        image_bytes, section_table_offset, section_count, string_table_offset
    )
    return {
        "machine": layout.machine,
        "dll_characteristics": layout.dll_characteristics,
        "security_table_offset": layout.security_table_offset,
        "security_table_size": layout.security_table_size,
        "sections": sections,
        "authenticode_sha256": _pe_authenticode_sha256(
            image_bytes, layout, section_spans
        ),
    }


def parse_sbatlevel(sbatlevel_blob: bytes) -> str:
    """Decode shim's .sbatlevel section into [previous] and [latest] blocks."""
    if len(sbatlevel_blob) < 12:
        raise ValueError(f".sbatlevel too short ({len(sbatlevel_blob)} bytes)")
    version, previous_offset, latest_offset = struct.unpack_from(
        "<III", sbatlevel_blob, 0
    )
    if version != 0:
        raise ValueError(f"unexpected .sbatlevel header version {version}")
    previous_start = 4 + previous_offset
    latest_start = 4 + latest_offset
    if not 12 <= previous_start < latest_start < len(sbatlevel_blob):
        raise ValueError(
            f"invalid .sbatlevel offsets: prev={previous_start}, "
            f"latest={latest_start}, len={len(sbatlevel_blob)}"
        )
    previous_text = (
        sbatlevel_blob[previous_start:latest_start].split(b"\x00", 1)[0].decode("ascii")
    )
    latest_text = sbatlevel_blob[latest_start:].split(b"\x00", 1)[0].decode("ascii")
    return f"[previous]\n{previous_text.strip()}\n\n[latest]\n{latest_text.strip()}\n"


def spdx_id(prefix: str, value: str) -> str:
    """Return a valid SPDX identifier derived from prefix and value."""
    cleaned = re.sub(r"[^A-Za-z0-9.-]+", "-", value).strip("-")
    return f"SPDXRef-{prefix}-{cleaned}"


def _fail_verification(message: str) -> None:
    """Log a verification failure and terminate with a non-zero exit message."""
    LOGGER.error("%s", message)
    raise SystemExit(message)


def _verify_sbat_section(
    artifact_name: str, sections: dict[str, dict], expected_sbat: list[str]
) -> list[str]:
    """Verify the .sbat PE section layout and exact LF-only CSV lines."""
    if ".sbat" not in sections:
        _fail_verification(f"{artifact_name}: missing .sbat section")
    sbat_section = sections[".sbat"]
    if sbat_section["virtual_size"] > sbat_section["raw_data_size"]:
        _fail_verification(
            f"{artifact_name}: .sbat VirtualSize ({sbat_section['virtual_size']}) > "
            f"SizeOfRawData ({sbat_section['raw_data_size']})"
        )
    sbat_bytes = sbat_section["data"][: sbat_section["virtual_size"]].rstrip(b"\x00")
    if b"\r" in sbat_bytes:
        _fail_verification(f"{artifact_name}: CRLF found in .sbat section")
    sbat_lines = sbat_bytes.decode("utf-8").splitlines()
    if sbat_lines != expected_sbat:
        _fail_verification(
            f"{artifact_name}: .sbat mismatch:\n"
            f"  got:  {sbat_lines}\n  want: {expected_sbat}"
        )
    return sbat_lines


def _verify_shim_sections(
    artifact_spec: PeArtifactSpec,
    image_bytes: bytes,
    sections: dict[str, dict],
    verification_context: VerificationContext,
) -> None:
    """Verify .sbatlevel, .vendor_cert, and UTF-16LE DEFAULT_LOADER on shim."""
    if ".sbatlevel" not in sections:
        _fail_verification(f"{artifact_spec.name}: missing .sbatlevel section")
    sbatlevel_section = sections[".sbatlevel"]
    sbatlevel_text = parse_sbatlevel(
        sbatlevel_section["data"][: sbatlevel_section["virtual_size"]]
    )
    if sbatlevel_text != verification_context.expected_sbatlevel:
        _fail_verification(
            f"{artifact_spec.name}: .sbatlevel mismatch:\n"
            f"--- got ---\n{sbatlevel_text}\n"
            f"--- want ---\n{verification_context.expected_sbatlevel}"
        )
    if ".vendor_cert" not in sections:
        _fail_verification(f"{artifact_spec.name}: missing .vendor_cert section")
    if verification_context.vendor_cert_der not in sections[".vendor_cert"]["data"]:
        _fail_verification(
            f"{artifact_spec.name}: embedded .vendor_cert does not contain exact "
            f"{verification_context.vendor_cert_name} DER bytes"
        )
    if artifact_spec.expected_loader is None:
        _fail_verification(f"{artifact_spec.name}: missing expected DEFAULT_LOADER")
    expected_loader = artifact_spec.expected_loader
    assert expected_loader is not None
    loader_utf16 = expected_loader.encode("utf-16le") + b"\x00\x00"
    if loader_utf16 not in image_bytes:
        _fail_verification(
            f"{artifact_spec.name}: expected UTF-16LE DEFAULT_LOADER "
            f"{expected_loader!r} not found"
        )


def verify_pe_artifact(
    artifact_spec: PeArtifactSpec, verification_context: VerificationContext
) -> dict:
    """Verify one EFI PE binary fail-closed and return its SBOM artifact dict."""
    image_bytes = (verification_context.output_dir / artifact_spec.name).read_bytes()
    parsed_pe = parse_pe64(image_bytes)

    expected_machine = PE_MACHINES[artifact_spec.architecture]
    if parsed_pe["machine"] != expected_machine:
        _fail_verification(
            f"{artifact_spec.name}: unexpected PE machine "
            f"0x{parsed_pe['machine']:04x} (want 0x{expected_machine:04x})"
        )
    if parsed_pe["security_table_offset"] != 0 or parsed_pe["security_table_size"] != 0:
        _fail_verification(
            f"{artifact_spec.name}: expected unsigned PE output, "
            "found Security DataDirectory"
        )
    if not parsed_pe["dll_characteristics"] & NX_COMPAT_BIT:
        _fail_verification(
            f"{artifact_spec.name}: missing NX_COMPAT bit in "
            f"DllCharacteristics=0x{parsed_pe['dll_characteristics']:04x}"
        )
    for section_name, section in parsed_pe["sections"].items():
        if (section["characteristics"] & SECTION_MEM_WRITE) and (
            section["characteristics"] & SECTION_MEM_EXECUTE
        ):
            _fail_verification(
                f"{artifact_spec.name}: section {section_name!r} is "
                "writable+executable (breaks UEFI NX)"
            )

    sbat_lines = _verify_sbat_section(
        artifact_spec.name, parsed_pe["sections"], verification_context.expected_sbat
    )
    if artifact_spec.role == "shim":
        _verify_shim_sections(
            artifact_spec, image_bytes, parsed_pe["sections"], verification_context
        )

    file_sha256 = sha256_bytes(image_bytes)
    LOGGER.info(
        "[OK] %s: arch=%s size=%d machine=0x%04x DllChar=0x%04x (NX=1) "
        "sha256=%s authenticode_sha256=%s",
        artifact_spec.name,
        artifact_spec.architecture,
        len(image_bytes),
        parsed_pe["machine"],
        parsed_pe["dll_characteristics"],
        file_sha256,
        parsed_pe["authenticode_sha256"],
    )
    LOGGER.info("     .sbat:")
    for sbat_line in sbat_lines:
        LOGGER.info("       %s", sbat_line)
    if artifact_spec.role == "shim":
        LOGGER.info("     .sbatlevel: matches sbatlevel.expected.txt")
        LOGGER.info(
            "     .vendor_cert: contains exact %s (sha256=%s)",
            verification_context.vendor_cert_name,
            sha256_bytes(verification_context.vendor_cert_der),
        )
        LOGGER.info(
            "     DEFAULT_LOADER: %s (UTF-16LE verified)",
            artifact_spec.expected_loader,
        )

    return {
        "name": artifact_spec.name,
        "arch": artifact_spec.architecture,
        "role": artifact_spec.role,
        "size": len(image_bytes),
        "sha256": file_sha256,
        "authenticode_sha256": parsed_pe["authenticode_sha256"],
        "machine": f"0x{parsed_pe['machine']:04x}",
        "dll_characteristics": f"0x{parsed_pe['dll_characteristics']:04x}",
        "sbat": sbat_lines,
        "default_loader": artifact_spec.expected_loader,
    }


def verify_csv_artifact(
    output_dir: Path, csv_name: str, architecture: str, expected_line: str
) -> dict:
    """Verify one UCS-2LE fallback CSV file and return its SBOM artifact dict."""
    csv_bytes = (output_dir / csv_name).read_bytes()
    decoded_content = csv_bytes.decode("utf-16le").strip()
    if decoded_content != expected_line:
        _fail_verification(
            f"{csv_name}: unexpected UCS-2LE content {decoded_content!r} "
            f"(want {expected_line!r})"
        )
    file_sha256 = sha256_bytes(csv_bytes)
    LOGGER.info(
        "[OK] %s: arch=%s size=%d sha256=%s content=%r",
        csv_name,
        architecture,
        len(csv_bytes),
        file_sha256,
        decoded_content,
    )
    return {
        "name": csv_name,
        "arch": architecture,
        "role": "boot-csv",
        "size": len(csv_bytes),
        "sha256": file_sha256,
        "content": decoded_content,
    }


def _build_input_packages(
    cli_args: argparse.Namespace, sbom_inputs: SbomInputs
) -> list[dict]:
    """Build SPDX package entries for the base image, source, cert, and SBAT."""
    base_digest = cli_args.base_image_digest
    base_purl = (
        f"pkg:oci/debian@{base_digest}"
        "?repository_url=docker.io/library/debian&arch=amd64"
    )
    shim_tarball_url = (
        "https://github.com/rhboot/shim/releases/download/"
        f"{cli_args.shim_version}/shim-{cli_args.shim_version}.tar.bz2"
    )
    return [
        {
            "SPDXID": BASE_IMAGE_SPDX_ID,
            "name": "debian:trixie",
            "versionInfo": base_digest,
            "downloadLocation": cli_args.base_image_ref,
            "filesAnalyzed": False,
            "supplier": "Organization: Debian Project",
            "checksums": [
                {
                    "algorithm": "SHA256",
                    "checksumValue": base_digest.split(":", 1)[-1],
                }
            ],
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": base_purl,
                }
            ],
            "comment": f"Frozen APT snapshot: {cli_args.debian_snapshot}",
        },
        {
            "SPDXID": SHIM_SOURCE_SPDX_ID,
            "name": "shim",
            "versionInfo": cli_args.shim_version,
            "downloadLocation": shim_tarball_url,
            "filesAnalyzed": False,
            "licenseConcluded": "BSD-2-Clause-Patent",
            "licenseDeclared": "BSD-2-Clause-Patent",
            "supplier": "Organization: rhboot",
            "checksums": [
                {"algorithm": "SHA256", "checksumValue": cli_args.shim_sha256},
                {"algorithm": "SHA512", "checksumValue": cli_args.shim_sha512},
            ],
            "comment": (
                "PGP signature verified via gpgv against pjones.asc: "
                f"subkey={cli_args.shim_pgp_subkey}, primary={cli_args.shim_pgp_fpr}"
            ),
        },
        {
            "SPDXID": VENDOR_CERT_SPDX_ID,
            "name": "omarchy-root.der",
            "versionInfo": "2026-11-24",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "supplier": "Organization: Omacom Foundation",
            "checksums": [
                {
                    "algorithm": "SHA256",
                    "checksumValue": sha256_bytes(sbom_inputs.vendor_cert_der),
                }
            ],
            "comment": (
                "Embedded Secure Boot CA certificate (DER): "
                + "; ".join(sbom_inputs.certificate_metadata.splitlines())
            ),
        },
        {
            "SPDXID": VENDOR_SBAT_SPDX_ID,
            "name": "data/sbat.omarchy.csv",
            "versionInfo": "1",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "supplier": "Organization: Omacom Foundation",
            "checksums": [
                {
                    "algorithm": "SHA256",
                    "checksumValue": sha256_bytes(sbom_inputs.sbat_csv_bytes),
                }
            ],
            "comment": "; ".join(sbom_inputs.vendor_sbat_lines),
        },
    ]


def _build_toolchain_entries(
    debian_snapshot: str, toolchain_lines: list[str]
) -> tuple[list[dict], list[dict]]:
    """Build SPDX package entries and relationships for locked Debian packages."""
    packages: list[dict] = []
    relationships: list[dict] = []
    snapshot_url = f"http://snapshot.debian.org/archive/debian/{debian_snapshot}/"
    for lock_entry in toolchain_lines:
        package_and_arch, package_version = lock_entry.split("=", 1)
        package_name, package_arch = package_and_arch.split(":", 1)
        package_spdx_id = spdx_id("DebPkg", f"{package_name}-{package_arch}")
        packages.append(
            {
                "SPDXID": package_spdx_id,
                "name": package_name,
                "versionInfo": package_version,
                "downloadLocation": snapshot_url,
                "filesAnalyzed": False,
                "supplier": "Organization: Debian Project",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": (
                            f"pkg:deb/debian/{package_name}@{package_version}"
                            f"?arch={package_arch}"
                        ),
                    }
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": BASE_IMAGE_SPDX_ID,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": package_spdx_id,
            }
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

        packages.append(
            {
                "SPDXID": artifact_spdx_id,
                "name": artifact_record["name"],
                "versionInfo": f"{shim_version}-omarchy1",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "BSD-2-Clause-Patent",
                "licenseDeclared": "BSD-2-Clause-Patent",
                "supplier": "Organization: Omacom Foundation",
                "checksums": [
                    {"algorithm": "SHA256", "checksumValue": artifact_record["sha256"]}
                ],
                "comment": "; ".join(comment_parts),
            }
        )
        relationships.extend(
            [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": artifact_spdx_id,
                },
                {
                    "spdxElementId": artifact_spdx_id,
                    "relationshipType": "GENERATED_FROM",
                    "relatedSpdxElement": SHIM_SOURCE_SPDX_ID,
                },
                {
                    "spdxElementId": BASE_IMAGE_SPDX_ID,
                    "relationshipType": "BUILD_TOOL_OF",
                    "relatedSpdxElement": artifact_spdx_id,
                },
            ]
        )
        if artifact_record["role"] in ("shim", "mokmanager", "fallback"):
            relationships.append(
                {
                    "spdxElementId": artifact_spdx_id,
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": VENDOR_SBAT_SPDX_ID,
                }
            )
        if artifact_record["role"] == "shim":
            relationships.append(
                {
                    "spdxElementId": artifact_spdx_id,
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": VENDOR_CERT_SPDX_ID,
                }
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
    packages = _build_input_packages(cli_args, sbom_inputs)
    toolchain_packages, toolchain_relationships = _build_toolchain_entries(
        cli_args.debian_snapshot, sbom_inputs.toolchain_lines
    )
    artifact_packages, artifact_relationships = _build_artifact_entries(
        cli_args.shim_version, artifact_records
    )
    packages.extend(toolchain_packages)
    packages.extend(artifact_packages)
    relationships = toolchain_relationships + artifact_relationships

    document_namespace = (
        f"https://omarchy.org/spdx/shim-{cli_args.shim_version}"
        f"-omarchy-{cli_args.debian_snapshot}"
    )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"omarchy-shim-{cli_args.shim_version}-x86_64-aarch64",
        "documentNamespace": document_namespace,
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
            "(x86_64 and aarch64). "
            "Flags: POST_PROCESS_PE_FLAGS='-n -x', "
            f"SBAT_AUTOMATIC_DATE={cli_args.sbat_automatic_date}, "
            "ENABLE_CODESIGN_EKU=off, OSLABEL=Omarchy, "
            f"SOURCE_DATE_EPOCH={source_date_epoch}."
        ),
        "packages": packages,
        "relationships": relationships,
    }


def _inspect_vendor_cert(vendor_cert_path: Path) -> str:
    """Read X.509 metadata from the DER vendor certificate via openssl."""
    return subprocess.check_output(
        [
            "openssl",
            "x509",
            "-inform",
            "der",
            "-in",
            str(vendor_cert_path),
            "-noout",
            "-subject",
            "-issuer",
            "-serial",
            "-dates",
        ],
        text=True,
    ).strip()


def verify_and_build_sbom(cli_args: argparse.Namespace) -> Path:
    """Verify all built shim artifacts and write sbom.spdx.json to output_dir."""
    output_dir = Path(cli_args.out_dir)
    vendor_cert_path = Path(cli_args.vendor_cert)
    sbat_csv_path = Path(cli_args.sbat_csv)

    vendor_cert_der = vendor_cert_path.read_bytes()
    sbat_csv_bytes = sbat_csv_path.read_bytes()
    if b"\r" in sbat_csv_bytes:
        _fail_verification(f"CRLF detected in {sbat_csv_path}")
    vendor_sbat_lines = [
        line for line in sbat_csv_bytes.decode("utf-8").splitlines() if line.strip()
    ]
    verification_context = VerificationContext(
        output_dir=output_dir,
        vendor_cert_name=vendor_cert_path.name,
        vendor_cert_der=vendor_cert_der,
        expected_sbat=EXPECTED_SBAT_HEADER + vendor_sbat_lines,
        expected_sbatlevel=Path(cli_args.sbatlevel_expected).read_text(
            encoding="utf-8"
        ),
    )

    LOGGER.info(
        "=== Fail-closed PE, NX, SBAT, .sbatlevel, and .vendor_cert verification ==="
    )
    artifact_records = [
        verify_pe_artifact(artifact_spec, verification_context)
        for artifact_spec in ARTIFACTS
    ]
    artifact_records.extend(
        verify_csv_artifact(output_dir, csv_name, architecture, expected_line)
        for csv_name, architecture, expected_line in CSV_ARTIFACTS
    )

    toolchain_lines = [
        line.strip()
        for line in Path(cli_args.toolchain_lock)
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    sbom_inputs = SbomInputs(
        vendor_cert_der=vendor_cert_der,
        certificate_metadata=_inspect_vendor_cert(vendor_cert_path),
        sbat_csv_bytes=sbat_csv_bytes,
        vendor_sbat_lines=vendor_sbat_lines,
        toolchain_lines=toolchain_lines,
    )
    source_date_epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "1795522430"))
    sbom_document = build_sbom_document(
        cli_args, artifact_records, sbom_inputs, source_date_epoch
    )

    sbom_path = output_dir / "sbom.spdx.json"
    sbom_path.write_text(
        json.dumps(sbom_document, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    LOGGER.info(
        "[OK] Generated deterministic SPDX 2.3 SBOM: %s (sha256=%s, packages=%d)",
        sbom_path,
        sha256_file(sbom_path),
        len(sbom_document["packages"]),
    )
    return sbom_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for verification and SBOM generation."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--vendor-cert", required=True)
    parser.add_argument("--sbat-csv", required=True)
    parser.add_argument("--sbatlevel-expected", required=True)
    parser.add_argument("--toolchain-lock", required=True)
    parser.add_argument("--base-image-ref", required=True)
    parser.add_argument("--base-image-digest", required=True)
    parser.add_argument("--debian-snapshot", required=True)
    parser.add_argument("--shim-version", required=True)
    parser.add_argument("--shim-sha256", required=True)
    parser.add_argument("--shim-sha512", required=True)
    parser.add_argument("--shim-pgp-fpr", required=True)
    parser.add_argument("--shim-pgp-subkey", required=True)
    parser.add_argument("--sbat-automatic-date", required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    configure_logging()
    verify_and_build_sbom(parse_args(argv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
