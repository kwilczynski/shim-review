#!/usr/bin/env python3
"""Fail-closed PE/SBAT/cert verifier and deterministic SPDX 2.3 SBOM generator
for Omarchy's shim 16.1 x86_64 and aarch64 reproducible container build.

Uses Python standard library modules plus the openssl CLI for X.509 certificate
metadata inspection.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import logging
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
from typing import NoReturn

from scripts.sbom_builder import (
    BASE_IMAGE_SPDX_ID,
    BUILD_ENV_SPDX_ID,
    BUNDLED_GNUEFI_SPDX_ID,
    BUNDLED_OPENSSL_SPDX_ID,
    SbomInputs,
    build_sbom_document,
    spdx_id,
)

LOGGER = logging.getLogger(__name__)

PE_MACHINES = {
    "x86_64": 0x8664,
    "aarch64": 0xAA64,
}
EFI_APPLICATION_SUBSYSTEM = 10
MIN_SECTION_ALIGNMENT = 4096
NX_COMPAT_BIT = 0x0100
SECTION_MEM_EXECUTE = 0x20000000
SECTION_MEM_WRITE = 0x80000000

EXPECTED_SBAT_HEADER = [
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md",
    "shim,4,UEFI shim,shim,1,https://github.com/rhboot/shim",
]

__all__ = [
    "ARTIFACTS",
    "BASE_IMAGE_SPDX_ID",
    "BUILD_ENV_SPDX_ID",
    "BUNDLED_GNUEFI_SPDX_ID",
    "BUNDLED_OPENSSL_SPDX_ID",
    "CSV_ARTIFACTS",
    "EFI_APPLICATION_SUBSYSTEM",
    "EXPECTED_SBAT_HEADER",
    "LOGGER",
    "NX_COMPAT_BIT",
    "PE_MACHINES",
    "PeArtifactSpec",
    "SECTION_MEM_EXECUTE",
    "SECTION_MEM_WRITE",
    "SbomInputs",
    "VerificationContext",
    "build_sbom_document",
    "configure_logging",
    "main",
    "parse_args",
    "parse_pe64",
    "parse_sbatlevel",
    "sha256_bytes",
    "sha256_file",
    "spdx_id",
    "verify_and_build_sbom",
    "verify_csv_artifact",
    "verify_pe_artifact",
]


@dataclass(frozen=True)
class CoffHeader:
    """COFF header fields and optional-header location."""

    machine: int
    section_count: int
    symbol_table_offset: int
    symbol_count: int
    optional_header_offset: int
    optional_header_size: int


@dataclass(frozen=True)
class PeLayout:
    """Offsets and header fields extracted from a PE32+ image."""

    machine: int
    subsystem: int
    dll_characteristics: int
    section_alignment: int
    size_of_headers: int
    checksum_offset: int
    security_directory_offset: int


@dataclass(frozen=True)
class PeSecurityDirectory:
    """Offset and size of the PE Authenticode Security DataDirectory."""

    table_offset: int
    table_size: int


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
    expected_sbat_bytes: bytes
    expected_sbatlevel: str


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


def _parse_dos_and_coff_header(image_bytes: bytes) -> CoffHeader:
    """Parse DOS and COFF headers and return validated offsets and counts."""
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
    optional_header_size = struct.unpack_from("<H", image_bytes, pe_header_offset + 20)[
        0
    ]
    optional_header_offset = pe_header_offset + 24
    if optional_header_size < 152 or (
        optional_header_offset + optional_header_size > len(image_bytes)
    ):
        raise ValueError("PE optional header too small")
    return CoffHeader(
        machine=machine,
        section_count=section_count,
        symbol_table_offset=symbol_table_offset,
        symbol_count=symbol_count,
        optional_header_offset=optional_header_offset,
        optional_header_size=optional_header_size,
    )


def _parse_coff_string_table_bounds(
    image_bytes: bytes, symbol_table_offset: int, symbol_count: int
) -> tuple[int, int]:
    """Validate and return COFF string-table offset and declared byte size."""
    if not symbol_table_offset:
        return 0, 0
    string_table_offset = symbol_table_offset + symbol_count * 18
    if string_table_offset + 4 > len(image_bytes):
        raise ValueError("COFF string table header extends past EOF")
    string_table_size = struct.unpack_from("<I", image_bytes, string_table_offset)[0]
    if string_table_size < 4 or string_table_offset + string_table_size > len(
        image_bytes
    ):
        raise ValueError("COFF string table size exceeds image bounds")
    return string_table_offset, string_table_size


def _parse_coff_and_optional_header(
    image_bytes: bytes,
) -> tuple[PeLayout, PeSecurityDirectory, tuple[int, int, int, int]]:
    """Parse DOS, COFF, and PE32+ optional headers with strict bounds checks."""
    coff_header = _parse_dos_and_coff_header(image_bytes)
    optional_offset = coff_header.optional_header_offset
    optional_magic = struct.unpack_from("<H", image_bytes, optional_offset)[0]
    if optional_magic != 0x020B:
        raise ValueError(
            f"unexpected optional header magic 0x{optional_magic:04x} "
            "(expected PE32+ 0x020b)"
        )
    data_directory_count = struct.unpack_from("<I", image_bytes, optional_offset + 108)[
        0
    ]
    if data_directory_count <= 4:
        raise ValueError("missing Security DataDirectory slot")
    if 112 + data_directory_count * 8 > coff_header.optional_header_size:
        raise ValueError("PE data directory count exceeds optional header size")
    size_of_headers = struct.unpack_from("<I", image_bytes, optional_offset + 60)[0]
    section_table_offset = optional_offset + coff_header.optional_header_size
    if size_of_headers > len(image_bytes) or (
        section_table_offset + coff_header.section_count * 40 > size_of_headers
    ):
        raise ValueError("PE section table exceeds SizeOfHeaders")

    string_table_offset, string_table_size = _parse_coff_string_table_bounds(
        image_bytes, coff_header.symbol_table_offset, coff_header.symbol_count
    )
    security_directory_offset = optional_offset + 112 + 4 * 8
    table_offset, table_size = struct.unpack_from(
        "<II", image_bytes, security_directory_offset
    )
    layout = PeLayout(
        machine=coff_header.machine,
        subsystem=struct.unpack_from("<H", image_bytes, optional_offset + 68)[0],
        dll_characteristics=struct.unpack_from("<H", image_bytes, optional_offset + 70)[
            0
        ],
        section_alignment=struct.unpack_from("<I", image_bytes, optional_offset + 32)[
            0
        ],
        size_of_headers=size_of_headers,
        checksum_offset=optional_offset + 64,
        security_directory_offset=security_directory_offset,
    )
    return (
        layout,
        PeSecurityDirectory(table_offset=table_offset, table_size=table_size),
        (
            section_table_offset,
            coff_header.section_count,
            string_table_offset,
            string_table_size,
        ),
    )


def _decode_section_name(
    image_bytes: bytes,
    raw_name: bytes,
    string_table_offset: int,
    string_table_size: int,
) -> str:
    """Decode an 8-byte COFF section name or /NNN string-table reference."""
    section_name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
    if section_name.startswith("/") and section_name[1:].isdigit():
        if not string_table_offset:
            raise ValueError(
                f"section {section_name!r} references missing COFF string table"
            )
        relative_offset = int(section_name[1:])
        if relative_offset < 4 or relative_offset >= string_table_size:
            raise ValueError(
                f"section {section_name!r} string-table offset out of bounds"
            )
        string_slice = image_bytes[
            string_table_offset
            + relative_offset : string_table_offset
            + string_table_size
        ]
        if b"\x00" not in string_slice:
            raise ValueError(f"unterminated COFF string-table entry {section_name!r}")
        return string_slice.split(b"\x00", 1)[0].decode("ascii", "replace")
    return section_name


def _parse_pe_sections(
    image_bytes: bytes, table_bounds: tuple[int, int, int, int]
) -> tuple[dict[str, dict], list[tuple[int, int]]]:
    """Parse the PE section table, rejecting duplicate names and OOB bounds."""
    section_table_offset, section_count, string_table_offset, string_table_size = (
        table_bounds
    )
    sections: dict[str, dict] = {}
    section_spans: list[tuple[int, int]] = []
    for section_index in range(section_count):
        header_offset = section_table_offset + section_index * 40
        section_name = _decode_section_name(
            image_bytes,
            image_bytes[header_offset : header_offset + 8],
            string_table_offset,
            string_table_size,
        )
        if section_name in sections:
            raise ValueError(f"duplicate PE section name {section_name!r}")
        virtual_size, virtual_address, raw_data_size, raw_data_offset = (
            struct.unpack_from("<IIII", image_bytes, header_offset + 8)
        )
        if raw_data_offset + raw_data_size > len(image_bytes):
            raise ValueError(f"section {section_name!r} extends past EOF")
        sections[section_name] = {
            "virtual_size": virtual_size,
            "virtual_address": virtual_address,
            "raw_data_size": raw_data_size,
            "characteristics": struct.unpack_from(
                "<I", image_bytes, header_offset + 36
            )[0],
            "data": image_bytes[raw_data_offset : raw_data_offset + raw_data_size],
        }
        if raw_data_size:
            section_spans.append((raw_data_offset, raw_data_size))
    return sections, section_spans


def _pe_authenticode_sha256(
    image_bytes: bytes,
    layout: PeLayout,
    security_dir: PeSecurityDirectory,
    section_spans: list[tuple[int, int]],
) -> str:
    """Compute the Authenticode PE SHA-256 digest with contiguous sections."""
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
        if span_offset > hashed_end_offset:
            raise ValueError(
                f"gap before PE section at 0x{span_offset:x} > "
                f"0x{hashed_end_offset:x}"
            )
        digest.update(image_bytes[span_offset : span_offset + span_size])
        hashed_end_offset = span_offset + span_size
    signed_content_end = (
        len(image_bytes) - security_dir.table_size
        if security_dir.table_size
        else len(image_bytes)
    )
    if signed_content_end > hashed_end_offset:
        digest.update(image_bytes[hashed_end_offset:signed_content_end])
    if signed_content_end % 8:
        digest.update(b"\x00" * (8 - (signed_content_end % 8)))
    return digest.hexdigest()


def parse_pe64(image_bytes: bytes) -> dict:
    """Parse a PE32+ binary and return metadata, sections, and Authenticode hash."""
    layout, security_dir, table_bounds = _parse_coff_and_optional_header(image_bytes)
    sections, section_spans = _parse_pe_sections(image_bytes, table_bounds)
    return {
        "machine": layout.machine,
        "subsystem": layout.subsystem,
        "dll_characteristics": layout.dll_characteristics,
        "section_alignment": layout.section_alignment,
        "security_table_offset": security_dir.table_offset,
        "security_table_size": security_dir.table_size,
        "sections": sections,
        "authenticode_sha256": _pe_authenticode_sha256(
            image_bytes, layout, security_dir, section_spans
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
    previous_slice = sbatlevel_blob[previous_start:latest_start]
    latest_slice = sbatlevel_blob[latest_start:]
    if b"\x00" not in previous_slice:
        raise ValueError("unterminated [previous] payload in .sbatlevel")
    if b"\x00" not in latest_slice:
        raise ValueError("unterminated [latest] payload in .sbatlevel")
    previous_text = previous_slice.split(b"\x00", 1)[0].decode("ascii")
    latest_text = latest_slice.split(b"\x00", 1)[0].decode("ascii")
    return f"[previous]\n{previous_text.strip()}\n\n[latest]\n{latest_text.strip()}\n"


def _fail_verification(message: str) -> NoReturn:
    """Log a verification failure once with timestamp and exit non-zero."""
    LOGGER.error("%s", message)
    raise SystemExit(1)


def _require_section_payload(
    artifact_name: str, sections: dict[str, dict], section_name: str
) -> tuple[bytes, bytes]:
    """Return (virtual_payload, trailing_padding) for a required PE section."""
    if section_name not in sections:
        _fail_verification(f"{artifact_name}: missing {section_name} section")
    section = sections[section_name]
    if section["virtual_size"] > section["raw_data_size"]:
        _fail_verification(
            f"{artifact_name}: {section_name} VirtualSize ({section['virtual_size']})"
            f" exceeds SizeOfRawData ({section['raw_data_size']})"
        )
    virtual_size = section["virtual_size"]
    return section["data"][:virtual_size], section["data"][virtual_size:]


def _verify_sbat_section(
    artifact_name: str, sections: dict[str, dict], expected_sbat_bytes: bytes
) -> list[str]:
    """Verify exact LF-terminated .sbat bytes and zero-only section padding."""
    sbat_payload, sbat_padding = _require_section_payload(
        artifact_name, sections, ".sbat"
    )
    if sbat_padding.strip(b"\x00"):
        _fail_verification(f"{artifact_name}: non-zero trailing padding in .sbat")
    if b"\r" in sbat_payload:
        _fail_verification(f"{artifact_name}: CRLF found in .sbat section")
    actual_bytes = sbat_payload.rstrip(b"\x00")
    if actual_bytes != expected_sbat_bytes:
        _fail_verification(
            f"{artifact_name}: .sbat mismatch:\n"
            f"  got:  {actual_bytes!r}\n  want: {expected_sbat_bytes!r}"
        )
    return actual_bytes.decode("utf-8").split("\n")[:-1]


def _verify_vendor_cert_table(
    artifact_name: str,
    sections: dict[str, dict],
    vendor_cert_der: bytes,
    vendor_cert_name: str,
) -> None:
    """Validate shim's 16-byte .vendor_cert cert_table header and DER payload."""
    cert_blob, _ = _require_section_payload(artifact_name, sections, ".vendor_cert")
    if len(cert_blob) < 16:
        _fail_verification(f"{artifact_name}: .vendor_cert table header too short")
    auth_size, deauth_size, auth_offset, deauth_offset = struct.unpack_from(
        "<IIII", cert_blob, 0
    )
    if deauth_size != 0:
        _fail_verification(
            f"{artifact_name}: unexpected non-empty vendor_dbx ({deauth_size} bytes)"
        )
    if auth_offset < 16 or auth_offset + auth_size > len(cert_blob):
        _fail_verification(
            f"{artifact_name}: invalid .vendor_cert authorized range "
            f"(offset={auth_offset}, size={auth_size}, len={len(cert_blob)})"
        )
    if deauth_offset < auth_offset + auth_size or deauth_offset > len(cert_blob):
        _fail_verification(
            f"{artifact_name}: invalid .vendor_cert deauthorized offset {deauth_offset}"
        )
    if cert_blob[auth_offset : auth_offset + auth_size] != vendor_cert_der:
        _fail_verification(
            f"{artifact_name}: .vendor_cert authorized certificate does not match "
            f"exact {vendor_cert_name} DER bytes"
        )


def _verify_shim_sections(
    artifact_spec: PeArtifactSpec,
    sections: dict[str, dict],
    verification_context: VerificationContext,
) -> None:
    """Verify .sbatlevel, .vendor_cert table, and mapped UTF-16LE DEFAULT_LOADER."""
    sbatlevel_blob, _ = _require_section_payload(
        artifact_spec.name, sections, ".sbatlevel"
    )
    sbatlevel_text = parse_sbatlevel(sbatlevel_blob)
    if sbatlevel_text != verification_context.expected_sbatlevel:
        _fail_verification(
            f"{artifact_spec.name}: .sbatlevel mismatch:\n"
            f"--- got ---\n{sbatlevel_text}\n"
            f"--- want ---\n{verification_context.expected_sbatlevel}"
        )
    _verify_vendor_cert_table(
        artifact_spec.name,
        sections,
        verification_context.vendor_cert_der,
        verification_context.vendor_cert_name,
    )
    if artifact_spec.expected_loader is None:
        _fail_verification(f"{artifact_spec.name}: missing expected DEFAULT_LOADER")
    loader_utf16 = artifact_spec.expected_loader.encode("utf-16le") + b"\x00\x00"
    if not any(loader_utf16 in section["data"] for section in sections.values()):
        _fail_verification(
            f"{artifact_spec.name}: expected UTF-16LE DEFAULT_LOADER "
            f"{artifact_spec.expected_loader!r} not found in mapped PE sections"
        )


def _verify_pe_nx_and_alignment(artifact_spec: PeArtifactSpec, parsed_pe: dict) -> None:
    """Verify EFI subsystem, 4 KiB section alignment, NX_COMPAT, and W^X."""
    expected_machine = PE_MACHINES[artifact_spec.architecture]
    if parsed_pe["machine"] != expected_machine:
        _fail_verification(
            f"{artifact_spec.name}: unexpected PE machine "
            f"0x{parsed_pe['machine']:04x} (want 0x{expected_machine:04x})"
        )
    if parsed_pe["subsystem"] != EFI_APPLICATION_SUBSYSTEM:
        _fail_verification(
            f"{artifact_spec.name}: unexpected PE subsystem "
            f"{parsed_pe['subsystem']} (want EFI_APPLICATION=10)"
        )
    section_alignment = parsed_pe["section_alignment"]
    if (
        section_alignment < MIN_SECTION_ALIGNMENT
        or section_alignment & (section_alignment - 1) != 0
    ):
        _fail_verification(
            f"{artifact_spec.name}: invalid SectionAlignment={section_alignment} "
            "(require power of 2 >= 4096)"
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
        if section["virtual_address"] % section_alignment != 0:
            _fail_verification(
                f"{artifact_spec.name}: section {section_name!r} VirtualAddress "
                f"0x{section['virtual_address']:x} is not {section_alignment}-byte aligned"
            )
        if (section["characteristics"] & SECTION_MEM_WRITE) and (
            section["characteristics"] & SECTION_MEM_EXECUTE
        ):
            _fail_verification(
                f"{artifact_spec.name}: section {section_name!r} is "
                "writable+executable (breaks UEFI NX)"
            )


def verify_pe_artifact(
    artifact_spec: PeArtifactSpec, verification_context: VerificationContext
) -> dict:
    """Verify one EFI PE binary fail-closed and return its SBOM artifact dict."""
    image_bytes = (verification_context.output_dir / artifact_spec.name).read_bytes()
    parsed_pe = parse_pe64(image_bytes)
    _verify_pe_nx_and_alignment(artifact_spec, parsed_pe)

    sbat_lines = _verify_sbat_section(
        artifact_spec.name,
        parsed_pe["sections"],
        verification_context.expected_sbat_bytes,
    )
    if artifact_spec.role == "shim":
        _verify_shim_sections(
            artifact_spec, parsed_pe["sections"], verification_context
        )

    file_sha256 = sha256_bytes(image_bytes)
    LOGGER.info(
        "[OK] %s: arch=%s size=%d machine=0x%04x subsystem=%d align=%d "
        "DllChar=0x%04x (NX=1) sha256=%s authenticode_sha256=%s",
        artifact_spec.name,
        artifact_spec.architecture,
        len(image_bytes),
        parsed_pe["machine"],
        parsed_pe["subsystem"],
        parsed_pe["section_alignment"],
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
            "     .vendor_cert: cert_table matches exact %s (deauth=0, sha256=%s)",
            verification_context.vendor_cert_name,
            sha256_bytes(verification_context.vendor_cert_der),
        )
        LOGGER.info(
            "     DEFAULT_LOADER: %s (UTF-16LE string present in mapped sections)",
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
    """Verify exact UCS-2LE (UTF-16LE + LF) fallback CSV bytes."""
    csv_bytes = (output_dir / csv_name).read_bytes()
    expected_bytes = (expected_line + "\n").encode("utf-16le")
    if csv_bytes != expected_bytes:
        _fail_verification(
            f"{csv_name}: unexpected UCS-2LE bytes "
            f"(got {csv_bytes!r}, want {expected_bytes!r})"
        )
    file_sha256 = sha256_bytes(csv_bytes)
    LOGGER.info(
        "[OK] %s: arch=%s size=%d sha256=%s content=%r",
        csv_name,
        architecture,
        len(csv_bytes),
        file_sha256,
        expected_line,
    )
    return {
        "name": csv_name,
        "arch": architecture,
        "role": "boot-csv",
        "size": len(csv_bytes),
        "sha256": file_sha256,
        "content": expected_line,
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


def _load_expected_sbat(sbat_csv_path: Path) -> tuple[bytes, bytes, list[str]]:
    """Validate sbat.omarchy.csv (LF-only, no blank lines) and build expected bytes."""
    sbat_csv_bytes = sbat_csv_path.read_bytes()
    if b"\r" in sbat_csv_bytes:
        _fail_verification(f"CRLF detected in {sbat_csv_path}")
    if not sbat_csv_bytes.endswith(b"\n"):
        _fail_verification(f"missing trailing LF in {sbat_csv_path}")
    vendor_sbat_lines = sbat_csv_bytes[:-1].decode("utf-8").split("\n")
    if not vendor_sbat_lines or any(not line.strip() for line in vendor_sbat_lines):
        _fail_verification(f"blank line detected in {sbat_csv_path}")
    expected_sbat_bytes = (
        "\n".join(EXPECTED_SBAT_HEADER + vendor_sbat_lines) + "\n"
    ).encode("utf-8")
    return sbat_csv_bytes, expected_sbat_bytes, vendor_sbat_lines


def verify_and_build_sbom(cli_args: argparse.Namespace) -> Path:
    """Verify all built shim artifacts and write sbom.spdx.json to output_dir."""
    output_dir = Path(cli_args.out_dir)
    vendor_cert_path = Path(cli_args.vendor_cert)
    vendor_cert_der = vendor_cert_path.read_bytes()
    sbat_csv_bytes, expected_sbat_bytes, vendor_sbat_lines = _load_expected_sbat(
        Path(cli_args.sbat_csv)
    )
    verification_context = VerificationContext(
        output_dir=output_dir,
        vendor_cert_name=vendor_cert_path.name,
        vendor_cert_der=vendor_cert_der,
        expected_sbat_bytes=expected_sbat_bytes,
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

    toolchain_lock_bytes = Path(cli_args.toolchain_lock).read_bytes()
    sbom_inputs = SbomInputs(
        vendor_cert_der=vendor_cert_der,
        certificate_metadata=_inspect_vendor_cert(vendor_cert_path),
        sbat_csv_bytes=sbat_csv_bytes,
        vendor_sbat_lines=vendor_sbat_lines,
        toolchain_lines=[
            line.strip()
            for line in toolchain_lock_bytes.decode("utf-8").splitlines()
            if line.strip()
        ],
        toolchain_lock_sha256=sha256_bytes(toolchain_lock_bytes),
    )
    sbom_document = build_sbom_document(
        cli_args,
        artifact_records,
        sbom_inputs,
        int(os.environ.get("SOURCE_DATE_EPOCH", "1795522430")),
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
    for flag in (
        "--out-dir",
        "--vendor-cert",
        "--sbat-csv",
        "--sbatlevel-expected",
        "--toolchain-lock",
        "--base-image-ref",
        "--base-image-digest",
        "--debian-snapshot",
        "--shim-version",
        "--shim-sha256",
        "--shim-sha512",
        "--shim-pgp-fpr",
        "--shim-pgp-subkey",
        "--sbat-automatic-date",
    ):
        parser.add_argument(flag, required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    configure_logging()
    verify_and_build_sbom(parse_args(argv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
