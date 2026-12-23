#!/usr/bin/env python3
"""Unit and integration tests for scripts/verify_and_sbom.py."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import io
import logging
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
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


@dataclass(frozen=True)
class PeOptions:
    """Header options for constructing a synthetic PE32+ image."""

    machine: int = 0x8664
    magic: int = 0x020B
    dll_characteristics: int = verify_and_sbom.NX_COMPAT_BIT
    data_directory_count: int = 16
    security_directory: tuple[int, int] = (0, 0)
    tail: bytes = b""


def build_sbatlevel_blob(
    previous: str = SAMPLE_PREVIOUS_SBATLEVEL,
    latest: str = SAMPLE_LATEST_SBATLEVEL,
    version: int = 0,
) -> bytes:
    """Build a binary shim .sbatlevel payload."""
    previous_bytes = previous.encode("ascii") + b"\x00"
    latest_bytes = latest.encode("ascii") + b"\x00"
    previous_offset = 8
    latest_offset = previous_offset + len(previous_bytes)
    header = struct.pack("<III", version, previous_offset, latest_offset)
    return header + previous_bytes + latest_bytes


def _pack_pe_sections(
    sections: list[SectionSpec], size_of_headers: int
) -> tuple[bytes, bytes, bytes]:
    """Pack section headers, section bodies, and an optional COFF string table."""
    string_table = bytearray(4)
    section_headers = bytearray()
    section_bodies = bytearray()
    raw_cursor = size_of_headers
    virtual_cursor = 0x1000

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
        section_headers.extend(
            name_field
            + struct.pack(
                "<IIIIIIHHI",
                virtual_size,
                virtual_cursor,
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
        virtual_cursor += max(
            0x1000, ((max(virtual_size, raw_data_size) + 0xFFF) & ~0xFFF)
        )

    if len(string_table) > 4:
        struct.pack_into("<I", string_table, 0, len(string_table))
        return bytes(section_headers), bytes(section_bodies), bytes(string_table)
    return bytes(section_headers), bytes(section_bodies), b""


def build_synthetic_pe64(
    sections: list[SectionSpec], options: PeOptions | None = None
) -> bytes:
    """Build a minimal valid PE32+ image with optional COFF string table."""
    pe_options = options or PeOptions()
    pe_header_offset = 0x80
    optional_header_size = 240
    size_of_headers = (
        (pe_header_offset + 24 + optional_header_size + len(sections) * 40) + 0x1FF
    ) & ~0x1FF
    section_headers, section_bodies, string_table = _pack_pe_sections(
        sections, size_of_headers
    )
    symbol_table_offset = size_of_headers + len(section_bodies) if string_table else 0

    dos_header = bytearray(pe_header_offset)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, pe_header_offset)

    coff_header = struct.pack(
        "<4sHHIIIHH",
        b"PE\x00\x00",
        pe_options.machine,
        len(sections),
        0,
        symbol_table_offset,
        0,
        optional_header_size,
        0x0022,
    )

    optional_header = bytearray(optional_header_size)
    struct.pack_into("<H", optional_header, 0, pe_options.magic)
    struct.pack_into("<I", optional_header, 60, size_of_headers)
    struct.pack_into("<H", optional_header, 70, pe_options.dll_characteristics)
    struct.pack_into("<I", optional_header, 108, pe_options.data_directory_count)
    struct.pack_into(
        "<II",
        optional_header,
        112 + 4 * 8,
        pe_options.security_directory[0],
        pe_options.security_directory[1],
    )

    image = bytearray(dos_header + coff_header + optional_header + section_headers)
    image.extend(b"\x00" * (size_of_headers - len(image)))
    image.extend(section_bodies)
    image.extend(string_table)
    image.extend(pe_options.tail)
    return bytes(image)


def build_valid_shim_sections(
    *,
    loader: str = r"\\systemd-bootx64.efi",
    sbat_bytes: bytes | None = None,
    sbatlevel_bytes: bytes | None = None,
    cert_bytes: bytes = SAMPLE_CERT_DER,
) -> list[SectionSpec]:
    """Return a valid section set for a synthetic shimx64.efi."""
    sbat_payload = (
        sbat_bytes
        if sbat_bytes is not None
        else ("\n".join(SAMPLE_SBAT_LINES) + "\n").encode("utf-8")
    )
    sbatlevel_payload = (
        sbatlevel_bytes if sbatlevel_bytes is not None else build_sbatlevel_blob()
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
        SectionSpec(
            ".vendor_cert", b"\x00" * 16 + cert_bytes, characteristics=SECTION_RO
        ),
    ]


class TestPeParser(unittest.TestCase):
    """Tests for PE32+ parsing and Authenticode SHA-256 calculation."""

    def test_parses_pe64_and_coff_long_section_names(self) -> None:
        """Long section names are decoded via the COFF string table."""
        pe_bytes = build_synthetic_pe64(build_valid_shim_sections())
        parsed = verify_and_sbom.parse_pe64(pe_bytes)
        self.assertEqual(parsed["machine"], 0x8664)
        self.assertEqual(parsed["dll_characteristics"], verify_and_sbom.NX_COMPAT_BIT)
        self.assertIn(".sbat", parsed["sections"])
        self.assertIn(".sbatlevel", parsed["sections"])
        self.assertIn(".vendor_cert", parsed["sections"])
        self.assertIn(SAMPLE_CERT_DER, parsed["sections"][".vendor_cert"]["data"])

    def test_authenticode_zero_pads_non_8_byte_aligned_pe(self) -> None:
        """Unsigned PEs are zero-padded to an 8-byte boundary before hashing."""
        unaligned_image = build_synthetic_pe64(
            [SectionSpec(".text", b"\x90" * 13, characteristics=SECTION_RX)]
        )
        self.assertNotEqual(len(unaligned_image) % 8, 0)
        pad_length = 8 - (len(unaligned_image) % 8)
        aligned_image = build_synthetic_pe64(
            [SectionSpec(".text", b"\x90" * 13, characteristics=SECTION_RX)],
            options=PeOptions(tail=b"\x00" * pad_length),
        )
        self.assertEqual(len(aligned_image) % 8, 0)
        self.assertEqual(
            verify_and_sbom.parse_pe64(unaligned_image)["authenticode_sha256"],
            verify_and_sbom.parse_pe64(aligned_image)["authenticode_sha256"],
        )

    def test_rejects_invalid_headers(self) -> None:
        """Malformed MZ, PE, optional header, magic, and RVA counts fail."""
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

    def test_rejects_corrupt_section_bounds(self) -> None:
        """Sections extending past EOF or overlapping earlier sections fail."""
        truncated_image = build_synthetic_pe64([SectionSpec(".text", b"\x90" * 64)])[
            :-1
        ]
        with self.assertRaisesRegex(ValueError, "extends past EOF"):
            verify_and_sbom.parse_pe64(truncated_image)

        overlapping_image = bytearray(
            build_synthetic_pe64(
                [
                    SectionSpec(".text", b"\x90" * 32, characteristics=SECTION_RX),
                    SectionSpec(".data", b"\x00" * 32, characteristics=SECTION_RO),
                ]
            )
        )
        first_section_offset = struct.unpack_from(
            "<I", overlapping_image, 0x80 + 24 + 240 + 20
        )[0]
        struct.pack_into(
            "<I",
            overlapping_image,
            0x80 + 24 + 240 + 40 + 20,
            first_section_offset + 8,
        )
        with self.assertRaisesRegex(ValueError, "overlapping PE section"):
            verify_and_sbom.parse_pe64(bytes(overlapping_image))


class TestSbatLevelAndSpdxId(unittest.TestCase):
    """Tests for .sbatlevel decoding, SPDX IDs, and timestamped logging."""

    def test_parse_sbatlevel_valid(self) -> None:
        """Valid .sbatlevel payloads decode into [previous] and [latest]."""
        sbatlevel_blob = build_sbatlevel_blob()
        self.assertEqual(
            verify_and_sbom.parse_sbatlevel(sbatlevel_blob), SAMPLE_SBATLEVEL_TEXT
        )

    def test_parse_sbatlevel_rejects_malformed(self) -> None:
        """Short blobs, non-zero versions, and invalid offsets raise ValueError."""
        with self.assertRaisesRegex(ValueError, "too short"):
            verify_and_sbom.parse_sbatlevel(b"\x00" * 8)

        with self.assertRaisesRegex(ValueError, "header version"):
            verify_and_sbom.parse_sbatlevel(build_sbatlevel_blob(version=1))

        invalid_offsets = struct.pack("<III", 0, 20, 8) + b"x" * 32
        with self.assertRaisesRegex(ValueError, "invalid .sbatlevel offsets"):
            verify_and_sbom.parse_sbatlevel(invalid_offsets)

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

    def test_configure_logging_emits_utc_timestamps(self) -> None:
        """Configured logger writes UTC ISO-8601 date stamps on every log line."""
        stream = io.StringIO()
        root_logger = logging.getLogger()
        previous_handlers = list(root_logger.handlers)
        previous_level = root_logger.level
        try:
            with contextlib.redirect_stdout(stream):
                verify_and_sbom.configure_logging()
                verify_and_sbom.LOGGER.info("timestamp check %d", 1)
        finally:
            root_logger.handlers.clear()
            for handler in previous_handlers:
                root_logger.addHandler(handler)
            root_logger.setLevel(previous_level)

        self.assertRegex(
            stream.getvalue().strip(),
            r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z INFO timestamp check 1$",
        )


class TestFailClosedArtifactChecks(unittest.TestCase):
    """Tests verifying every fail-closed PE and CSV rejection path."""

    def _run_verify(
        self,
        pe_bytes: bytes,
        artifact_spec: verify_and_sbom.PeArtifactSpec | None = None,
    ) -> dict:
        target_spec = artifact_spec or verify_and_sbom.ARTIFACTS[0]
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            (output_dir / target_spec.name).write_bytes(pe_bytes)
            verification_context = verify_and_sbom.VerificationContext(
                output_dir=output_dir,
                vendor_cert_name="omarchy-root.der",
                vendor_cert_der=SAMPLE_CERT_DER,
                expected_sbat=SAMPLE_SBAT_LINES,
                expected_sbatlevel=SAMPLE_SBATLEVEL_TEXT,
            )
            with self.assertLogs(verify_and_sbom.LOGGER, level="INFO"):
                return verify_and_sbom.verify_pe_artifact(
                    target_spec, verification_context
                )

    def test_valid_synthetic_shim_passes(self) -> None:
        """A clean synthetic shimx64.efi passes all verification gates."""
        record = self._run_verify(build_synthetic_pe64(build_valid_shim_sections()))
        self.assertEqual(record["name"], "shimx64.efi")
        self.assertEqual(record["machine"], "0x8664")
        self.assertEqual(record["dll_characteristics"], "0x0100")

    def test_rejects_wrong_machine_signed_nx_and_wx(self) -> None:
        """Wrong machine, embedded signature, missing NX, and W+X sections fail."""
        sections = build_valid_shim_sections()

        wrong_arch = build_synthetic_pe64(sections, options=PeOptions(machine=0xAA64))
        with self.assertRaisesRegex(SystemExit, "unexpected PE machine"):
            self._run_verify(wrong_arch)

        signed_image = build_synthetic_pe64(
            sections, options=PeOptions(security_directory=(0x200, 64))
        )
        with self.assertRaisesRegex(SystemExit, "expected unsigned PE"):
            self._run_verify(signed_image)

        without_nx = build_synthetic_pe64(
            sections, options=PeOptions(dll_characteristics=0x0000)
        )
        with self.assertRaisesRegex(SystemExit, "missing NX_COMPAT"):
            self._run_verify(without_nx)

        writable_exec_sections = [
            SectionSpec(".text", b"\x90" * 16, characteristics=SECTION_WX)
        ] + sections[1:]
        with self.assertRaisesRegex(SystemExit, "writable\\+executable"):
            self._run_verify(build_synthetic_pe64(writable_exec_sections))

    def test_rejects_sbat_defects(self) -> None:
        """Missing .sbat, oversized VirtualSize, CRLF, and mismatched lines fail."""
        base_sections = build_valid_shim_sections()
        without_sbat = [section for section in base_sections if section.name != ".sbat"]
        with self.assertRaisesRegex(SystemExit, "missing .sbat section"):
            self._run_verify(build_synthetic_pe64(without_sbat))

        oversized_sbat_vsize = [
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
        with self.assertRaisesRegex(SystemExit, "VirtualSize"):
            self._run_verify(build_synthetic_pe64(oversized_sbat_vsize))

        crlf_sbat = ("\r\n".join(SAMPLE_SBAT_LINES) + "\r\n").encode("utf-8")
        with self.assertRaisesRegex(SystemExit, "CRLF found"):
            self._run_verify(
                build_synthetic_pe64(build_valid_shim_sections(sbat_bytes=crlf_sbat))
            )

        wrong_sbat = ("\n".join(verify_and_sbom.EXPECTED_SBAT_HEADER) + "\n").encode(
            "utf-8"
        )
        with self.assertRaisesRegex(SystemExit, ".sbat mismatch"):
            self._run_verify(
                build_synthetic_pe64(build_valid_shim_sections(sbat_bytes=wrong_sbat))
            )

    def test_rejects_shim_sbatlevel_cert_and_loader_defects(self) -> None:
        """Missing or mismatched .sbatlevel, .vendor_cert, and DEFAULT_LOADER fail."""
        base_sections = build_valid_shim_sections()

        without_sbatlevel = [
            section for section in base_sections if section.name != ".sbatlevel"
        ]
        with self.assertRaisesRegex(SystemExit, "missing .sbatlevel"):
            self._run_verify(build_synthetic_pe64(without_sbatlevel))

        mismatched_sbatlevel = build_sbatlevel_blob(
            latest="sbat,1,2024010100\nshim,4\n"
        )
        with self.assertRaisesRegex(SystemExit, ".sbatlevel mismatch"):
            self._run_verify(
                build_synthetic_pe64(
                    build_valid_shim_sections(sbatlevel_bytes=mismatched_sbatlevel)
                )
            )

        without_vendor_cert = [
            section for section in base_sections if section.name != ".vendor_cert"
        ]
        with self.assertRaisesRegex(SystemExit, "missing .vendor_cert"):
            self._run_verify(build_synthetic_pe64(without_vendor_cert))

        with self.assertRaisesRegex(SystemExit, "does not contain exact"):
            self._run_verify(
                build_synthetic_pe64(build_valid_shim_sections(cert_bytes=b"WRONG"))
            )

        with self.assertRaisesRegex(SystemExit, "DEFAULT_LOADER"):
            self._run_verify(
                build_synthetic_pe64(build_valid_shim_sections(loader=r"\\grubx64.efi"))
            )

    def test_verify_csv_artifact_valid_and_invalid(self) -> None:
        """UCS-2LE fallback CSV passes on exact match and fails on mismatch."""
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

            (output_dir / csv_name).write_bytes("tampered\n".encode("utf-16le"))
            with self.assertLogs(verify_and_sbom.LOGGER, level="ERROR"):
                with self.assertRaisesRegex(SystemExit, "unexpected UCS-2LE content"):
                    verify_and_sbom.verify_csv_artifact(
                        output_dir, csv_name, architecture, expected_line
                    )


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

    def test_reproduces_committed_sbom_and_logs_timestamps(self) -> None:
        """main() reproduces sbom.spdx.json byte-for-byte with UTC log stamps."""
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
            self.assertEqual(
                (output_dir / "sbom.spdx.json").read_bytes(),
                (REPO_ROOT / "sbom.spdx.json").read_bytes(),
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

    def test_rejects_crlf_in_vendor_sbat_csv(self) -> None:
        """CRLF line endings in sbat.omarchy.csv fail closed."""
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            crlf_csv = output_dir / "sbat.omarchy.csv"
            crlf_csv.write_bytes(b"shim.omarchy,1,Omacom Foundation,shim,16.1,url\r\n")
            cli_args = verify_and_sbom.parse_args(
                self._make_cli_argv(output_dir, crlf_csv)
            )
            with self.assertLogs(verify_and_sbom.LOGGER, level="ERROR"):
                with self.assertRaisesRegex(SystemExit, "CRLF detected"):
                    verify_and_sbom.verify_and_build_sbom(cli_args)


if __name__ == "__main__":
    unittest.main()
