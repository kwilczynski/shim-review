#!/usr/bin/env python3
"""Unit and integration tests for scripts/verify_and_sbom.py."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import io
import json
import logging
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
import time
import unittest

from scripts import verify_and_sbom

REPO_ROOT = Path(__file__).resolve().parent.parent

SECTION_CNT_CODE = 0x00000020
SECTION_MEM_READ = 0x40000000
SECTION_RX = SECTION_CNT_CODE | verify_and_sbom.SECTION_MEM_EXECUTE | SECTION_MEM_READ
SECTION_RO = SECTION_MEM_READ
SECTION_WX = (
    verify_and_sbom.SECTION_MEM_WRITE
    | verify_and_sbom.SECTION_MEM_EXECUTE
    | SECTION_MEM_READ
)

SAMPLE_CERT_DER = b"\x30\x82\x00\x20" + b"OMARCHY-TEST-DER-CERT-BYTES"
SAMPLE_SBAT_LINES = verify_and_sbom.EXPECTED_SBAT_HEADER + [
    "shim.omarchy,1,Omacom Foundation,shim,16.1,https://omarchy.org"
]
SAMPLE_SBAT_BYTES = ("\n".join(SAMPLE_SBAT_LINES) + "\n").encode("utf-8")
SAMPLE_PREVIOUS_SBATLEVEL = "sbat,1,2023012900\nshim,2\ngrub,3\n"
SAMPLE_LATEST_SBATLEVEL = "sbat,1,2025051000\nshim,4\ngrub,4\n"
SAMPLE_SBATLEVEL_TEXT = (
    f"[previous]\n{SAMPLE_PREVIOUS_SBATLEVEL.strip()}\n\n"
    f"[latest]\n{SAMPLE_LATEST_SBATLEVEL.strip()}\n"
)


@dataclass(frozen=True)
class SectionSpec:
    """Section definition for constructing a synthetic PE32+ image."""

    name: str
    data: bytes
    characteristics: int = SECTION_RO
    virtual_size: int | None = None
    virtual_address_override: int | None = None


@dataclass(frozen=True)
class PeOptions:
    """Header options for constructing a synthetic PE32+ image."""

    machine: int = 0x8664
    magic: int = 0x020B
    subsystem: int = verify_and_sbom.EFI_APPLICATION_SUBSYSTEM
    section_alignment: int = 4096
    file_alignment: int = 4096
    dll_characteristics: int = verify_and_sbom.NX_COMPAT_BIT
    data_directory_count: int = 16


@dataclass(frozen=True)
class PeTailOptions:
    """Optional security directory and trailing bytes for synthetic PE images."""

    security_directory: tuple[int, int] = (0, 0)
    tail: bytes = b""


def build_vendor_cert_table(
    authorized_cert: bytes = SAMPLE_CERT_DER,
    deauthorized_cert: bytes = b"",
    *,
    authorized_size_override: int | None = None,
    authorized_offset_override: int | None = None,
) -> bytes:
    """Build a shim .vendor_cert section matching shim's cert_table layout."""
    authorized_offset = (
        16 if authorized_offset_override is None else authorized_offset_override
    )
    authorized_size = (
        len(authorized_cert)
        if authorized_size_override is None
        else authorized_size_override
    )
    deauthorized_offset = authorized_offset + len(authorized_cert)
    header = struct.pack(
        "<IIII",
        authorized_size,
        len(deauthorized_cert),
        authorized_offset,
        deauthorized_offset,
    )
    return header + authorized_cert + deauthorized_cert


def build_sbatlevel_blob(
    previous: str = SAMPLE_PREVIOUS_SBATLEVEL,
    latest: str = SAMPLE_LATEST_SBATLEVEL,
    version: int = 0,
    *,
    terminate_previous: bool = True,
    terminate_latest: bool = True,
) -> bytes:
    """Build a binary shim .sbatlevel payload."""
    previous_bytes = previous.encode("ascii") + (b"\x00" if terminate_previous else b"")
    latest_bytes = latest.encode("ascii") + (b"\x00" if terminate_latest else b"")
    previous_offset = 8
    latest_offset = previous_offset + len(previous_bytes)
    header = struct.pack("<III", version, previous_offset, latest_offset)
    return header + previous_bytes + latest_bytes


def _pack_pe_sections(
    sections: list[SectionSpec], size_of_headers: int, section_alignment: int
) -> tuple[bytes, bytes, bytes, int]:
    """Pack section headers, section bodies, optional COFF string table, and size."""
    string_table = bytearray(4)
    section_headers = bytearray()
    section_bodies = bytearray()
    raw_cursor = size_of_headers
    virtual_cursor = max(4096, section_alignment)

    for section in sections:
        encoded_name = section.name.encode("ascii")
        if len(encoded_name) <= 8:
            name_field = encoded_name.ljust(8, b"\x00")
        else:
            name_field = f"/{len(string_table)}".encode("ascii").ljust(8, b"\x00")
            string_table.extend(encoded_name + b"\x00")

        virtual_size = (
            len(section.data) if section.virtual_size is None else section.virtual_size
        )
        raw_data_size = len(section.data)
        virtual_address = (
            virtual_cursor
            if section.virtual_address_override is None
            else section.virtual_address_override
        )
        section_headers.extend(
            name_field
            + struct.pack(
                "<IIIIIIHHI",
                virtual_size,
                virtual_address,
                raw_data_size,
                raw_cursor,
                0,
                0,
                0,
                0,
                section.characteristics,
            )
        )
        section_bodies.extend(section.data)
        raw_cursor += raw_data_size
        align_step = max(4096, section_alignment)
        virtual_cursor += max(
            align_step,
            ((max(virtual_size, raw_data_size) + align_step - 1) // align_step)
            * align_step,
        )

    if len(string_table) > 4:
        struct.pack_into("<I", string_table, 0, len(string_table))
        return (
            bytes(section_headers),
            bytes(section_bodies),
            bytes(string_table),
            virtual_cursor,
        )
    return bytes(section_headers), bytes(section_bodies), b"", virtual_cursor


def build_synthetic_pe64(
    sections: list[SectionSpec],
    options: PeOptions | None = None,
    tail_options: PeTailOptions | None = None,
) -> bytes:
    """Build a valid PE32+ EFI application image with optional COFF string table."""
    pe_options = options or PeOptions()
    extra = tail_options or PeTailOptions()
    size_of_headers = 0x1000
    section_headers, section_bodies, string_table, size_of_image = _pack_pe_sections(
        sections, size_of_headers, pe_options.section_alignment
    )
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)
    coff_header = struct.pack(
        "<4sHHIIIHH",
        b"PE\x00\x00",
        pe_options.machine,
        len(sections),
        0,
        size_of_headers + len(section_bodies) if string_table else 0,
        0,
        240,
        0x0022,
    )
    optional_header = bytearray(240)
    struct.pack_into("<H", optional_header, 0, pe_options.magic)
    struct.pack_into("<I", optional_header, 32, pe_options.section_alignment)
    struct.pack_into("<I", optional_header, 36, pe_options.file_alignment)
    struct.pack_into("<I", optional_header, 56, size_of_image)
    struct.pack_into("<I", optional_header, 60, size_of_headers)
    struct.pack_into("<H", optional_header, 68, pe_options.subsystem)
    struct.pack_into("<H", optional_header, 70, pe_options.dll_characteristics)
    struct.pack_into("<I", optional_header, 108, pe_options.data_directory_count)
    struct.pack_into("<II", optional_header, 144, *extra.security_directory)
    image = bytearray(dos_header + coff_header + optional_header + section_headers)
    image.extend(b"\x00" * (size_of_headers - len(image)))
    image.extend(section_bodies + string_table + extra.tail)
    return bytes(image)


def build_valid_shim_sections(
    *,
    loader: str = r"\\systemd-bootx64.efi",
    sbat_bytes: bytes | None = None,
    sbatlevel_bytes: bytes | None = None,
    vendor_cert_table: bytes | None = None,
) -> list[SectionSpec]:
    """Return a valid section set for a synthetic shimx64.efi."""
    sbat_payload = SAMPLE_SBAT_BYTES if sbat_bytes is None else sbat_bytes
    sbatlevel_payload = (
        build_sbatlevel_blob() if sbatlevel_bytes is None else sbatlevel_bytes
    )
    cert_table_payload = (
        build_vendor_cert_table() if vendor_cert_table is None else vendor_cert_table
    )
    return [
        SectionSpec(".text", b"\x90" * 32, characteristics=SECTION_RX),
        SectionSpec(
            ".rodata",
            loader.encode("utf-16le") + b"\x00\x00",
            characteristics=SECTION_RO,
        ),
        SectionSpec(".sbat", sbat_payload, characteristics=SECTION_RO),
        SectionSpec(".sbatlevel", sbatlevel_payload, characteristics=SECTION_RO),
        SectionSpec(".vendor_cert", cert_table_payload, characteristics=SECTION_RO),
    ]


class TestPeParser(unittest.TestCase):
    """Tests for PE32+ parsing and Authenticode SHA-256 calculation."""

    def test_parses_pe64_and_coff_long_section_names(self) -> None:
        """Long section names are decoded via the COFF string table."""
        pe_bytes = build_synthetic_pe64(build_valid_shim_sections())
        parsed = verify_and_sbom.parse_pe64(pe_bytes)
        self.assertEqual(parsed["machine"], 0x8664)
        self.assertEqual(parsed["subsystem"], verify_and_sbom.EFI_APPLICATION_SUBSYSTEM)
        self.assertEqual(parsed["section_alignment"], 4096)
        self.assertEqual(parsed["dll_characteristics"], verify_and_sbom.NX_COMPAT_BIT)
        self.assertIn(".sbat", parsed["sections"])
        self.assertIn(".sbatlevel", parsed["sections"])
        self.assertIn(".vendor_cert", parsed["sections"])

    def test_authenticode_zero_pads_non_8_byte_aligned_pe(self) -> None:
        """Unsigned PEs are zero-padded to an 8-byte boundary before hashing."""
        unaligned_image = build_synthetic_pe64(
            [SectionSpec(".text", b"\x90" * 13, characteristics=SECTION_RX)]
        )
        self.assertNotEqual(len(unaligned_image) % 8, 0)
        pad_length = 8 - (len(unaligned_image) % 8)
        aligned_image = build_synthetic_pe64(
            [SectionSpec(".text", b"\x90" * 13, characteristics=SECTION_RX)],
            tail_options=PeTailOptions(tail=b"\x00" * pad_length),
        )
        self.assertEqual(len(aligned_image) % 8, 0)
        self.assertEqual(
            verify_and_sbom.parse_pe64(unaligned_image)["authenticode_sha256"],
            verify_and_sbom.parse_pe64(aligned_image)["authenticode_sha256"],
        )

    def test_rejects_invalid_headers_and_duplicate_sections(self) -> None:
        """Malformed headers, OOB RVA count, and duplicate section names fail."""
        with self.assertRaisesRegex(ValueError, "missing MZ header"):
            verify_and_sbom.parse_pe64(b"NOPE")

        bad_pe_signature = bytearray(build_synthetic_pe64([]))
        bad_pe_signature[0x80:0x84] = b"XXXX"
        with self.assertRaisesRegex(ValueError, "invalid PE header"):
            verify_and_sbom.parse_pe64(bytes(bad_pe_signature))

        small_optional_header = bytearray(build_synthetic_pe64([]))
        struct.pack_into("<H", small_optional_header, 0x80 + 20, 64)
        with self.assertRaisesRegex(ValueError, "optional header too small"):
            verify_and_sbom.parse_pe64(bytes(small_optional_header))

        pe32_image = build_synthetic_pe64([], options=PeOptions(magic=0x010B))
        with self.assertRaisesRegex(ValueError, "unexpected optional header magic"):
            verify_and_sbom.parse_pe64(pe32_image)

        missing_security_slot = build_synthetic_pe64(
            [], options=PeOptions(data_directory_count=4)
        )
        with self.assertRaisesRegex(ValueError, "missing Security DataDirectory"):
            verify_and_sbom.parse_pe64(missing_security_slot)

        oversized_rva_count = build_synthetic_pe64(
            [], options=PeOptions(data_directory_count=64)
        )
        with self.assertRaisesRegex(ValueError, "exceeds optional header size"):
            verify_and_sbom.parse_pe64(oversized_rva_count)

        duplicate_sections = build_synthetic_pe64(
            [
                SectionSpec(".text", b"\x90" * 16, characteristics=SECTION_WX),
                SectionSpec(".text", b"\x90" * 16, characteristics=SECTION_RX),
            ]
        )
        with self.assertRaisesRegex(ValueError, "duplicate PE section name"):
            verify_and_sbom.parse_pe64(duplicate_sections)

    def test_rejects_corrupt_section_bounds_and_gaps(self) -> None:
        """EOF truncation, overlapping sections, and raw section gaps fail."""
        truncated_image = build_synthetic_pe64([SectionSpec(".text", b"\x90" * 64)])[
            :-1
        ]
        with self.assertRaisesRegex(ValueError, "extends past EOF"):
            verify_and_sbom.parse_pe64(truncated_image)

        two_sections = build_synthetic_pe64(
            [
                SectionSpec(".text", b"\x90" * 32, characteristics=SECTION_RX),
                SectionSpec(".data", b"\x00" * 32, characteristics=SECTION_RO),
            ]
        )
        first_section_offset = struct.unpack_from(
            "<I", two_sections, 0x80 + 24 + 240 + 20
        )[0]

        overlapping = bytearray(two_sections)
        struct.pack_into(
            "<I", overlapping, 0x80 + 24 + 240 + 40 + 20, first_section_offset + 8
        )
        with self.assertRaisesRegex(ValueError, "overlapping PE section"):
            verify_and_sbom.parse_pe64(bytes(overlapping))

        gapped = bytearray(two_sections) + b"\x00" * 16
        struct.pack_into(
            "<I", gapped, 0x80 + 24 + 240 + 40 + 20, first_section_offset + 48
        )
        with self.assertRaisesRegex(ValueError, "gap before PE section"):
            verify_and_sbom.parse_pe64(bytes(gapped))


class TestSbatLevelSpdxAndLogging(unittest.TestCase):
    """Tests for .sbatlevel decoding, SPDX IDs, and UTC logging."""

    def test_parse_sbatlevel_valid(self) -> None:
        """Valid .sbatlevel payloads decode into [previous] and [latest]."""
        self.assertEqual(
            verify_and_sbom.parse_sbatlevel(build_sbatlevel_blob()),
            SAMPLE_SBATLEVEL_TEXT,
        )

    def test_parse_sbatlevel_rejects_malformed(self) -> None:
        """Short blobs, bad version, bad offsets, and missing NULs fail."""
        with self.assertRaisesRegex(ValueError, "too short"):
            verify_and_sbom.parse_sbatlevel(b"\x00" * 8)

        with self.assertRaisesRegex(ValueError, "header version"):
            verify_and_sbom.parse_sbatlevel(build_sbatlevel_blob(version=1))

        invalid_offsets = struct.pack("<III", 0, 20, 8) + b"x" * 32
        with self.assertRaisesRegex(ValueError, "invalid .sbatlevel offsets"):
            verify_and_sbom.parse_sbatlevel(invalid_offsets)

        no_prev_nul = build_sbatlevel_blob(terminate_previous=False)
        with self.assertRaisesRegex(ValueError, "unterminated \\[previous\\]"):
            verify_and_sbom.parse_sbatlevel(no_prev_nul)

        no_latest_nul = build_sbatlevel_blob(terminate_latest=False)
        with self.assertRaisesRegex(ValueError, "unterminated \\[latest\\]"):
            verify_and_sbom.parse_sbatlevel(no_latest_nul)

    def test_spdx_id_sanitizes_characters(self) -> None:
        """Disallowed characters become hyphens and outer hyphens are stripped."""
        self.assertEqual(
            verify_and_sbom.spdx_id("DebPkg", "libstdc++6:amd64/14"),
            "SPDXRef-DebPkg-libstdc-6-amd64-14",
        )
        self.assertEqual(
            verify_and_sbom.spdx_id("Artifact", "-shimx64.efi-"),
            "SPDXRef-Artifact-shimx64.efi",
        )

    def test_configure_logging_formats_utc_under_non_utc_timezone(self) -> None:
        """Logger converts a fixed epoch to UTC even when TZ is non-UTC."""
        stream = io.StringIO()
        root_logger = logging.getLogger()
        previous_handlers = list(root_logger.handlers)
        previous_level = root_logger.level
        previous_tz = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "Asia/Tokyo"
            time.tzset()
            with contextlib.redirect_stdout(stream):
                verify_and_sbom.configure_logging()
                record = logging.LogRecord(
                    name="test",
                    level=logging.INFO,
                    pathname=__file__,
                    lineno=1,
                    msg="fixed timestamp check",
                    args=(),
                    exc_info=None,
                )
                record.created = 1795522430.0
                root_logger.handlers[0].emit(record)
        finally:
            if previous_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = previous_tz
            time.tzset()
            root_logger.handlers.clear()
            for handler in previous_handlers:
                root_logger.addHandler(handler)
            root_logger.setLevel(previous_level)

        self.assertEqual(
            stream.getvalue().strip(),
            "2026-11-24T12:13:50Z INFO fixed timestamp check",
        )


class TestFailClosedArtifactChecks(unittest.TestCase):
    """Tests verifying every fail-closed PE and CSV rejection path."""

    def _run_verify(
        self,
        pe_bytes: bytes,
        artifact_spec: verify_and_sbom.PeArtifactSpec | None = None,
        *,
        expect_error_regex: str | None = None,
    ) -> dict | None:
        target_spec = artifact_spec or verify_and_sbom.ARTIFACTS[0]
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            (output_dir / target_spec.name).write_bytes(pe_bytes)
            verification_context = verify_and_sbom.VerificationContext(
                output_dir=output_dir,
                vendor_cert_name="omarchy-root.der",
                vendor_cert_der=SAMPLE_CERT_DER,
                expected_sbat_bytes=SAMPLE_SBAT_BYTES,
                expected_sbatlevel=SAMPLE_SBATLEVEL_TEXT,
            )
            if expect_error_regex is None:
                with self.assertLogs(verify_and_sbom.LOGGER, level="INFO"):
                    return verify_and_sbom.verify_pe_artifact(
                        target_spec, verification_context
                    )
            with self.assertLogs(verify_and_sbom.LOGGER, level="ERROR") as captured:
                with self.assertRaises(SystemExit) as exit_ctx:
                    verify_and_sbom.verify_pe_artifact(
                        target_spec, verification_context
                    )
            self.assertEqual(exit_ctx.exception.code, 1)
            self.assertRegex("\n".join(captured.output), expect_error_regex)
            return None

    def test_valid_synthetic_shim_passes(self) -> None:
        """A clean synthetic shimx64.efi passes all verification gates."""
        record = self._run_verify(build_synthetic_pe64(build_valid_shim_sections()))
        assert record is not None
        self.assertEqual(record["name"], "shimx64.efi")
        self.assertEqual(record["machine"], "0x8664")
        self.assertEqual(record["dll_characteristics"], "0x0100")

    def test_rejects_machine_subsystem_alignment_signed_nx_and_wx(self) -> None:
        """Wrong machine, subsystem, alignment, signature, NX, or W+X fails."""
        sections = build_valid_shim_sections()

        self._run_verify(
            build_synthetic_pe64(sections, options=PeOptions(machine=0xAA64)),
            expect_error_regex="unexpected PE machine",
        )
        self._run_verify(
            build_synthetic_pe64(sections, options=PeOptions(subsystem=3)),
            expect_error_regex="unexpected PE subsystem",
        )
        self._run_verify(
            build_synthetic_pe64(sections, options=PeOptions(section_alignment=512)),
            expect_error_regex="invalid SectionAlignment",
        )
        unaligned_vaddr = [
            SectionSpec(
                ".text",
                b"\x90" * 16,
                characteristics=SECTION_RX,
                virtual_address_override=0x1004,
            )
        ] + sections[1:]
        self._run_verify(
            build_synthetic_pe64(unaligned_vaddr),
            expect_error_regex="is not 4096-byte aligned",
        )
        self._run_verify(
            build_synthetic_pe64(
                sections, tail_options=PeTailOptions(security_directory=(0x200, 64))
            ),
            expect_error_regex="expected unsigned PE",
        )
        self._run_verify(
            build_synthetic_pe64(sections, options=PeOptions(dll_characteristics=0)),
            expect_error_regex="missing NX_COMPAT",
        )
        wx_sections = [
            SectionSpec(".text", b"\x90" * 16, characteristics=SECTION_WX)
        ] + sections[1:]
        self._run_verify(
            build_synthetic_pe64(wx_sections),
            expect_error_regex=r"writable\+executable",
        )

    def test_rejects_sbat_defects(self) -> None:
        """Missing .sbat, bad vsize, CRLF, missing final LF, and mismatch fail."""
        base_sections = build_valid_shim_sections()
        self._run_verify(
            build_synthetic_pe64(
                [section for section in base_sections if section.name != ".sbat"]
            ),
            expect_error_regex="missing .sbat section",
        )
        bad_vsize = [
            (
                SectionSpec(
                    ".sbat",
                    section.data,
                    characteristics=SECTION_RO,
                    virtual_size=len(section.data) + 16,
                )
                if section.name == ".sbat"
                else section
            )
            for section in base_sections
        ]
        self._run_verify(
            build_synthetic_pe64(bad_vsize), expect_error_regex="VirtualSize"
        )
        crlf_sbat = ("\r\n".join(SAMPLE_SBAT_LINES) + "\r\n").encode("utf-8")
        self._run_verify(
            build_synthetic_pe64(build_valid_shim_sections(sbat_bytes=crlf_sbat)),
            expect_error_regex="CRLF found",
        )
        no_trailing_lf = SAMPLE_SBAT_BYTES[:-1]
        self._run_verify(
            build_synthetic_pe64(build_valid_shim_sections(sbat_bytes=no_trailing_lf)),
            expect_error_regex=".sbat mismatch",
        )

    def test_rejects_sbatlevel_cert_table_and_overlay_loader(self) -> None:
        """Corrupt .sbatlevel, .vendor_cert header/dbx, and overlay loader fail."""
        base_sections = build_valid_shim_sections()

        self._run_verify(
            build_synthetic_pe64(
                [section for section in base_sections if section.name != ".sbatlevel"]
            ),
            expect_error_regex="missing .sbatlevel",
        )
        bad_sl_vsize = [
            (
                SectionSpec(
                    ".sbatlevel",
                    section.data,
                    characteristics=SECTION_RO,
                    virtual_size=len(section.data) + 8,
                )
                if section.name == ".sbatlevel"
                else section
            )
            for section in base_sections
        ]
        self._run_verify(
            build_synthetic_pe64(bad_sl_vsize),
            expect_error_regex=r"\.sbatlevel VirtualSize .* exceeds SizeOfRawData",
        )
        zero_len_cert = build_vendor_cert_table(authorized_size_override=0)
        self._run_verify(
            build_synthetic_pe64(
                build_valid_shim_sections(vendor_cert_table=zero_len_cert)
            ),
            expect_error_regex="does not match exact",
        )
        non_empty_dbx = build_vendor_cert_table(deauthorized_cert=b"REVOKED")
        self._run_verify(
            build_synthetic_pe64(
                build_valid_shim_sections(vendor_cert_table=non_empty_dbx)
            ),
            expect_error_regex="non-empty vendor_dbx",
        )
        overlay_loader = r"\\systemd-bootx64.efi".encode("utf-16le") + b"\x00\x00"
        self._run_verify(
            build_synthetic_pe64(
                build_valid_shim_sections(loader=r"\\grubx64.efi"),
                tail_options=PeTailOptions(tail=overlay_loader),
            ),
            expect_error_regex="not found in mapped PE sections",
        )

    def test_verify_csv_artifact_exact_bytes(self) -> None:
        """UCS-2LE CSV requires exact bytes without leading whitespace."""
        csv_name, architecture, expected_line = verify_and_sbom.CSV_ARTIFACTS[0]
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            (output_dir / csv_name).write_bytes(
                (expected_line + "\n").encode("utf-16le")
            )
            with self.assertLogs(verify_and_sbom.LOGGER, level="INFO"):
                record = verify_and_sbom.verify_csv_artifact(
                    output_dir, csv_name, architecture, expected_line
                )
            self.assertEqual(record["content"], expected_line)

            (output_dir / csv_name).write_bytes(
                (" " + expected_line + "\n").encode("utf-16le")
            )
            with self.assertLogs(verify_and_sbom.LOGGER, level="ERROR") as captured:
                with self.assertRaises(SystemExit) as exit_ctx:
                    verify_and_sbom.verify_csv_artifact(
                        output_dir, csv_name, architecture, expected_line
                    )
            self.assertEqual(exit_ctx.exception.code, 1)
            self.assertRegex("\n".join(captured.output), "unexpected UCS-2LE bytes")


class TestCommittedArtifactsEndToEnd(unittest.TestCase):
    """End-to-end tests against the committed shim binaries and SPDX SBOM."""

    def _make_cli_argv(self, output_dir: Path, sbat_csv_path: Path) -> list[str]:
        base_digest = (
            "sha256:1c2fd3096624441883bc13fd646c376664b3ee8a990fde0f6246e567349512e9"
        )
        return [
            "--out-dir",
            str(output_dir),
            "--vendor-cert",
            str(REPO_ROOT / "omarchy-root.der"),
            "--sbat-csv",
            str(sbat_csv_path),
            "--sbatlevel-expected",
            str(REPO_ROOT / "sbatlevel.expected.txt"),
            "--toolchain-lock",
            str(REPO_ROOT / "toolchain.lock"),
            "--base-image-ref",
            f"docker.io/library/debian:trixie@{base_digest}",
            "--base-image-digest",
            base_digest,
            "--debian-snapshot",
            "20261124T000000Z",
            "--shim-version",
            "16.1",
            "--shim-sha256",
            "46319cd228d8f2c06c744241c0f342412329a7c630436fce7f82cf6936b1d603",
            "--shim-sha512",
            (
                "ca5f80e82f3b80b622028f03ef23105c98ee1b6a25f52a59c823080a3202dd4b"
                "9962266489296e99f955eb92e36ce13e0b1d57f688350006bba45f2718f159fb"
            ),
            "--shim-pgp-fpr",
            "B00B48BC731AA8840FED9FB0EED266B70F4FEF10",
            "--shim-pgp-subkey",
            "02093E0D19DDE0F7DFFBB53C1FD3F540256A1372",
            "--sbat-automatic-date",
            "2025051000",
        ]

    def _assert_valid_sbom(self, sbom: dict) -> None:
        self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
        self.assertRegex(
            sbom["documentNamespace"],
            r"^https://omarchy\.org/spdx/shim-16\.1-omarchy-20261124T000000Z-[0-9a-f]{16}$",
        )
        packages_by_id = {pkg["SPDXID"]: pkg for pkg in sbom["packages"]}
        self.assertEqual(len(packages_by_id), len(sbom["packages"]))
        self.assertIn(verify_and_sbom.BUILD_ENV_SPDX_ID, packages_by_id)
        self.assertIn(verify_and_sbom.BUNDLED_OPENSSL_SPDX_ID, packages_by_id)
        self.assertIn(verify_and_sbom.BUNDLED_GNUEFI_SPDX_ID, packages_by_id)
        self.assertTrue(
            packages_by_id[verify_and_sbom.BASE_IMAGE_SPDX_ID][
                "downloadLocation"
            ].startswith("oci://")
        )
        self.assertIn(
            "libstdc%2B%2B6@",
            packages_by_id["SPDXRef-DebPkg-libstdc-6-amd64"]["externalRefs"][0][
                "referenceLocator"
            ],
        )
        valid_ids = set(packages_by_id) | {"SPDXRef-DOCUMENT"}
        for rel in sbom["relationships"]:
            self.assertIn(rel["spdxElementId"], valid_ids)
            self.assertIn(rel["relatedSpdxElement"], valid_ids)

    def test_committed_artifacts_and_sbom_structure(self) -> None:
        """main() verifies all committed binaries and emits a valid SPDX 2.3 SBOM."""
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            for artifact_name in (
                "shimx64.efi",
                "mmx64.efi",
                "fbx64.efi",
                "BOOTX64.CSV",
                "shimaa64.efi",
                "mmaa64.efi",
                "fbaa64.efi",
                "BOOTAA64.CSV",
            ):
                shutil.copy2(REPO_ROOT / artifact_name, output_dir / artifact_name)

            cli_argv = self._make_cli_argv(
                output_dir, REPO_ROOT / "data" / "sbat.omarchy.csv"
            )
            previous_epoch = os.environ.get("SOURCE_DATE_EPOCH")
            root_logger = logging.getLogger()
            previous_handlers = list(root_logger.handlers)
            previous_level = root_logger.level
            log_stream = io.StringIO()
            os.environ["SOURCE_DATE_EPOCH"] = "1795522430"
            try:
                with contextlib.redirect_stdout(log_stream):
                    exit_code = verify_and_sbom.main(cli_argv)
            finally:
                root_logger.handlers.clear()
                for handler in previous_handlers:
                    root_logger.addHandler(handler)
                root_logger.setLevel(previous_level)
                if previous_epoch is None:
                    os.environ.pop("SOURCE_DATE_EPOCH", None)
                else:
                    os.environ["SOURCE_DATE_EPOCH"] = previous_epoch

            self.assertEqual(exit_code, 0)
            self._assert_valid_sbom(
                json.loads((output_dir / "sbom.spdx.json").read_text("utf-8"))
            )
            log_lines = log_stream.getvalue().splitlines()
            self.assertGreater(len(log_lines), 10)
            timestamp_pattern = re.compile(
                r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z INFO "
            )
            for log_line in log_lines:
                self.assertRegex(log_line, timestamp_pattern)

    def test_committed_shim_authenticode_digests(self) -> None:
        """Committed shimx64.efi and shimaa64.efi match sbsign Authenticode hashes."""
        shim_x64 = verify_and_sbom.parse_pe64((REPO_ROOT / "shimx64.efi").read_bytes())
        shim_aa64 = verify_and_sbom.parse_pe64(
            (REPO_ROOT / "shimaa64.efi").read_bytes()
        )
        self.assertEqual(
            shim_x64["authenticode_sha256"],
            "a7d4bcb81421b2356cbea243fdc4664c96187adc9262fd05e7c9bbb1d903cd96",
        )
        self.assertEqual(
            shim_aa64["authenticode_sha256"],
            "95ba7986c502eb998186066e37955256881e6d1111eba27aa80535998d3d3658",
        )

    def test_rejects_crlf_and_blank_lines_in_vendor_sbat_csv(self) -> None:
        """CRLF and blank lines in sbat.omarchy.csv fail closed."""
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            for bad_payload, expected_msg in (
                (
                    b"shim.omarchy,1,Omacom Foundation,shim,16.1,url\r\n",
                    "CRLF detected",
                ),
                (
                    b"shim.omarchy,1,Omacom Foundation,shim,16.1,url",
                    "missing trailing LF",
                ),
                (b"shim.omarchy,1,Omacom Foundation,shim,16.1,url\n\n", "blank line"),
            ):
                bad_csv = output_dir / "sbat.omarchy.csv"
                bad_csv.write_bytes(bad_payload)
                cli_args = verify_and_sbom.parse_args(
                    self._make_cli_argv(output_dir, bad_csv)
                )
                with self.assertLogs(verify_and_sbom.LOGGER, level="ERROR") as captured:
                    with self.assertRaises(SystemExit) as exit_ctx:
                        verify_and_sbom.verify_and_build_sbom(cli_args)
                self.assertEqual(exit_ctx.exception.code, 1)
                self.assertRegex("\n".join(captured.output), expected_msg)


if __name__ == "__main__":
    unittest.main()
