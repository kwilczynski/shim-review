#!/usr/bin/env python3
"""Fail-closed PE/SBAT/cert verifier and deterministic SPDX 2.3 SBOM generator
for Omarchy's shim 16.1 x86_64 and aarch64 reproducible container build.

Uses Python standard library only so no extra runtime packages are needed.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

PE_MACHINES = {
    "x86_64": 0x8664,
    "aarch64": 0xAA64,
}
NX_COMPAT_BIT = 0x0100
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_WRITE = 0x80000000

EXPECTED_SBAT_HEADER = [
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md",
    "shim,4,UEFI shim,shim,1,https://github.com/rhboot/shim",
]

ARTIFACTS = [
    ("shimx64.efi", "x86_64", "shim", r"\\systemd-bootx64.efi"),
    ("mmx64.efi", "x86_64", "mokmanager", None),
    ("fbx64.efi", "x86_64", "fallback", None),
    ("shimaa64.efi", "aarch64", "shim", r"\\systemd-bootaa64.efi"),
    ("mmaa64.efi", "aarch64", "mokmanager", None),
    ("fbaa64.efi", "aarch64", "fallback", None),
]

CSV_ARTIFACTS = [
    ("BOOTX64.CSV", "x86_64", "shimx64.efi,Omarchy,,This is the boot entry for Omarchy"),
    ("BOOTAA64.CSV", "aarch64", "shimaa64.efi,Omarchy,,This is the boot entry for Omarchy"),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def parse_pe64(data: bytes) -> dict:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("missing MZ header")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off < 0x40 or pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("invalid PE header")
    machine, nsec = struct.unpack_from("<HH", data, pe_off + 4)
    sym_ptr, num_syms = struct.unpack_from("<II", data, pe_off + 12)
    strtab_off = sym_ptr + num_syms * 18 if sym_ptr else 0
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_size < 152 or opt_off + opt_size > len(data):
        raise ValueError("PE optional header too small")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x020B:
        raise ValueError(f"unexpected optional header magic 0x{magic:04x} (expected PE32+ 0x020b)")
    size_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    checksum_off = opt_off + 64
    dll_char = struct.unpack_from("<H", data, opt_off + 70)[0]
    num_rvas = struct.unpack_from("<I", data, opt_off + 108)[0]
    if num_rvas <= 4:
        raise ValueError("missing Security DataDirectory slot")
    cert_dir_off = opt_off + 112 + 4 * 8
    cert_off, cert_size = struct.unpack_from("<II", data, cert_dir_off)

    sec_off = opt_off + opt_size
    sections: dict[str, dict] = {}
    sec_spans: list[tuple[int, int]] = []
    for i in range(nsec):
        off = sec_off + i * 40
        raw_name = data[off : off + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
        if name.startswith("/") and strtab_off and name[1:].isdigit():
            str_off = strtab_off + int(name[1:])
            if str_off < len(data):
                name = data[str_off:].split(b"\x00", 1)[0].decode("ascii", "replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        if raw_ptr + raw_size > len(data):
            raise ValueError(f"section {name!r} extends past EOF")
        sections[name] = {
            "vsize": vsize,
            "vaddr": vaddr,
            "raw_size": raw_size,
            "raw_ptr": raw_ptr,
            "chars": chars,
            "data": data[raw_ptr : raw_ptr + raw_size],
        }
        if raw_size:
            sec_spans.append((raw_ptr, raw_size))

    # Standard PE Authenticode SHA-256 digest (Microsoft Authenticode PE spec / sbsign):
    # unsigned PEs are zero-padded to an 8-byte boundary before WIN_CERTIFICATE is appended.
    h = hashlib.sha256()
    h.update(data[:checksum_off])
    h.update(data[checksum_off + 4 : cert_dir_off])
    h.update(data[cert_dir_off + 8 : size_headers])
    done = size_headers
    for ptr, size in sorted(sec_spans):
        if ptr < done:
            raise ValueError(f"overlapping PE section at 0x{ptr:x} < 0x{done:x}")
        h.update(data[ptr : ptr + size])
        done = ptr + size
    end = len(data) - cert_size if cert_size else len(data)
    if end > done:
        h.update(data[done:end])
    if end % 8:
        h.update(b"\x00" * (8 - (end % 8)))

    return {
        "machine": machine,
        "dll_char": dll_char,
        "cert_off": cert_off,
        "cert_size": cert_size,
        "sections": sections,
        "authenticode_sha256": h.hexdigest(),
    }


def parse_sbatlevel(blob: bytes) -> str:
    if len(blob) < 12:
        raise ValueError(f".sbatlevel too short ({len(blob)} bytes)")
    version, prev_off, latest_off = struct.unpack_from("<III", blob, 0)
    if version != 0:
        raise ValueError(f"unexpected .sbatlevel header version {version}")
    prev_start = 4 + prev_off
    latest_start = 4 + latest_off
    if not (12 <= prev_start < latest_start < len(blob)):
        raise ValueError(
            f"invalid .sbatlevel offsets: prev={prev_start}, latest={latest_start}, len={len(blob)}"
        )
    prev_raw = blob[prev_start:latest_start].split(b"\x00", 1)[0].decode("ascii")
    latest_raw = blob[latest_start:].split(b"\x00", 1)[0].decode("ascii")
    return f"[previous]\n{prev_raw.strip()}\n\n[latest]\n{latest_raw.strip()}\n"


def spdx_id(prefix: str, value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9.-]+", "-", value).strip("-")
    return f"SPDXRef-{prefix}-{cleaned}"


def verify_and_build_sbom(args: argparse.Namespace) -> None:
    out_dir = Path(args.out_dir)
    cert_path = Path(args.vendor_cert)
    sbat_csv_path = Path(args.sbat_csv)
    sbatlevel_expected_path = Path(args.sbatlevel_expected)
    toolchain_lock_path = Path(args.toolchain_lock)

    cert_der = cert_path.read_bytes()
    sbat_csv_raw = sbat_csv_path.read_bytes()
    if b"\r" in sbat_csv_raw:
        raise SystemExit(f"CRLF detected in {sbat_csv_path}")
    vendor_sbat_lines = [l for l in sbat_csv_raw.decode("utf-8").splitlines() if l.strip()]
    expected_sbat = EXPECTED_SBAT_HEADER + vendor_sbat_lines
    expected_sbatlevel = sbatlevel_expected_path.read_text(encoding="utf-8")

    # Inspect embedded CA metadata via openssl (already installed via ca-certificates)
    cert_subj = subprocess.check_output(
        ["openssl", "x509", "-inform", "der", "-in", str(cert_path), "-noout", "-subject", "-issuer", "-serial", "-dates"],
        text=True,
    ).strip()

    artifact_records: list[dict] = []

    print("=== Fail-closed PE, NX, SBAT, .sbatlevel, and .vendor_cert verification ===")
    for name, arch, role, expected_loader in ARTIFACTS:
        path = out_dir / name
        data = path.read_bytes()
        pe = parse_pe64(data)

        want_machine = PE_MACHINES[arch]
        if pe["machine"] != want_machine:
            raise SystemExit(f"{name}: unexpected PE machine 0x{pe['machine']:04x} (want 0x{want_machine:04x})")
        if pe["cert_off"] != 0 or pe["cert_size"] != 0:
            raise SystemExit(f"{name}: expected unsigned PE output, found Security DataDirectory")
        if not (pe["dll_char"] & NX_COMPAT_BIT):
            raise SystemExit(f"{name}: missing NX_COMPAT bit in DllCharacteristics=0x{pe['dll_char']:04x}")
        for sec_name, sec in pe["sections"].items():
            if (sec["chars"] & SCN_MEM_WRITE) and (sec["chars"] & SCN_MEM_EXECUTE):
                raise SystemExit(f"{name}: section {sec_name!r} is writable+executable (breaks UEFI NX)")

        if ".sbat" not in pe["sections"]:
            raise SystemExit(f"{name}: missing .sbat section")
        sbat_sec = pe["sections"][".sbat"]
        if sbat_sec["vsize"] > sbat_sec["raw_size"]:
            raise SystemExit(
                f"{name}: .sbat VirtualSize ({sbat_sec['vsize']}) > SizeOfRawData ({sbat_sec['raw_size']})"
            )
        sbat_raw = sbat_sec["data"][: sbat_sec["vsize"]].rstrip(b"\x00")
        if b"\r" in sbat_raw:
            raise SystemExit(f"{name}: CRLF found in .sbat section")
        sbat_lines = sbat_raw.decode("utf-8").splitlines()
        if sbat_lines != expected_sbat:
            raise SystemExit(f"{name}: .sbat mismatch:\n  got:  {sbat_lines}\n  want: {expected_sbat}")

        sbatlevel_text = None
        if role == "shim":
            if ".sbatlevel" not in pe["sections"]:
                raise SystemExit(f"{name}: missing .sbatlevel section")
            sl_sec = pe["sections"][".sbatlevel"]
            sbatlevel_text = parse_sbatlevel(sl_sec["data"][: sl_sec["vsize"]])
            if sbatlevel_text != expected_sbatlevel:
                raise SystemExit(
                    f"{name}: .sbatlevel mismatch:\n--- got ---\n{sbatlevel_text}\n--- want ---\n{expected_sbatlevel}"
                )
            if ".vendor_cert" not in pe["sections"]:
                raise SystemExit(f"{name}: missing .vendor_cert section")
            vc_data = pe["sections"][".vendor_cert"]["data"]
            if cert_der not in vc_data:
                raise SystemExit(f"{name}: embedded .vendor_cert does not contain exact {cert_path.name} DER bytes")
            loader_utf16 = expected_loader.encode("utf-16le") + b"\x00\x00"
            if loader_utf16 not in data:
                raise SystemExit(f"{name}: expected UTF-16LE DEFAULT_LOADER {expected_loader!r} not found")

        file_sha256 = sha256_bytes(data)
        print(
            f"[OK] {name}: arch={arch} size={len(data)} machine=0x{pe['machine']:04x} "
            f"DllChar=0x{pe['dll_char']:04x} (NX=1) sha256={file_sha256} "
            f"authenticode_sha256={pe['authenticode_sha256']}"
        )
        print("     .sbat:")
        for line in sbat_lines:
            print(f"       {line}")
        if sbatlevel_text is not None:
            print("     .sbatlevel: matches sbatlevel.expected.txt")
            print(f"     .vendor_cert: contains exact {cert_path.name} (sha256={sha256_bytes(cert_der)})")
            print(f"     DEFAULT_LOADER: {expected_loader} (UTF-16LE verified)")

        artifact_records.append(
            {
                "name": name,
                "arch": arch,
                "role": role,
                "size": len(data),
                "sha256": file_sha256,
                "authenticode_sha256": pe["authenticode_sha256"],
                "machine": f"0x{pe['machine']:04x}",
                "dll_characteristics": f"0x{pe['dll_char']:04x}",
                "sbat": sbat_lines,
                "default_loader": expected_loader,
            }
        )

    for csv_name, arch, expected_line in CSV_ARTIFACTS:
        csv_path = out_dir / csv_name
        raw = csv_path.read_bytes()
        decoded = raw.decode("utf-16le").strip()
        if decoded != expected_line:
            raise SystemExit(f"{csv_name}: unexpected UCS-2LE content {decoded!r} (want {expected_line!r})")
        file_sha256 = sha256_bytes(raw)
        print(f"[OK] {csv_name}: arch={arch} size={len(raw)} sha256={file_sha256} content={decoded!r}")
        artifact_records.append(
            {
                "name": csv_name,
                "arch": arch,
                "role": "boot-csv",
                "size": len(raw),
                "sha256": file_sha256,
                "content": decoded,
            }
        )

    # Parse frozen toolchain.lock for SBOM dependency graph
    toolchain_lines = [
        line.strip()
        for line in toolchain_lock_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "1795522430"))
    created_iso = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    packages: list[dict] = []
    relationships: list[dict] = []

    base_pkg_id = "SPDXRef-BaseImage-debian-trixie"
    packages.append(
        {
            "SPDXID": base_pkg_id,
            "name": "debian:trixie",
            "versionInfo": args.base_image_digest,
            "downloadLocation": args.base_image_ref,
            "filesAnalyzed": False,
            "supplier": "Organization: Debian Project",
            "checksums": [{"algorithm": "SHA256", "checksumValue": args.base_image_digest.split(":", 1)[-1]}],
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:oci/debian@{args.base_image_digest}?repository_url=docker.io/library/debian&arch=amd64",
                }
            ],
            "comment": f"Frozen APT snapshot: {args.debian_snapshot}",
        }
    )

    src_pkg_id = "SPDXRef-Source-shim"
    packages.append(
        {
            "SPDXID": src_pkg_id,
            "name": "shim",
            "versionInfo": args.shim_version,
            "downloadLocation": f"https://github.com/rhboot/shim/releases/download/{args.shim_version}/shim-{args.shim_version}.tar.bz2",
            "filesAnalyzed": False,
            "licenseConcluded": "BSD-2-Clause-Patent",
            "licenseDeclared": "BSD-2-Clause-Patent",
            "supplier": "Organization: rhboot",
            "checksums": [
                {"algorithm": "SHA256", "checksumValue": args.shim_sha256},
                {"algorithm": "SHA512", "checksumValue": args.shim_sha512},
            ],
            "comment": (
                f"PGP signature verified via gpgv against pjones.asc: "
                f"subkey={args.shim_pgp_subkey}, primary={args.shim_pgp_fpr}"
            ),
        }
    )

    cert_pkg_id = "SPDXRef-Input-omarchy-root-der"
    packages.append(
        {
            "SPDXID": cert_pkg_id,
            "name": "omarchy-root.der",
            "versionInfo": "2026-11-24",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "supplier": "Organization: Omacom Foundation",
            "checksums": [{"algorithm": "SHA256", "checksumValue": sha256_bytes(cert_der)}],
            "comment": "Embedded Secure Boot CA certificate (DER): " + "; ".join(cert_subj.splitlines()),
        }
    )

    sbat_pkg_id = "SPDXRef-Input-sbat-omarchy-csv"
    packages.append(
        {
            "SPDXID": sbat_pkg_id,
            "name": "data/sbat.omarchy.csv",
            "versionInfo": "1",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "supplier": "Organization: Omacom Foundation",
            "checksums": [{"algorithm": "SHA256", "checksumValue": sha256_bytes(sbat_csv_raw)}],
            "comment": "; ".join(vendor_sbat_lines),
        }
    )

    toolchain_pkg_ids: list[str] = []
    for entry in toolchain_lines:
        # Format: package:arch=version
        pkg_arch, ver = entry.split("=", 1)
        pkg_name, pkg_arch_name = pkg_arch.split(":", 1)
        pid = spdx_id("DebPkg", f"{pkg_name}-{pkg_arch_name}")
        toolchain_pkg_ids.append(pid)
        packages.append(
            {
                "SPDXID": pid,
                "name": pkg_name,
                "versionInfo": ver,
                "downloadLocation": f"http://snapshot.debian.org/archive/debian/{args.debian_snapshot}/",
                "filesAnalyzed": False,
                "supplier": "Organization: Debian Project",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": f"pkg:deb/debian/{pkg_name}@{ver}?arch={pkg_arch_name}",
                    }
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": base_pkg_id,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": pid,
            }
        )

    for rec in artifact_records:
        aid = spdx_id("Artifact", rec["name"])
        comment_parts = [
            f"arch={rec['arch']}",
            f"role={rec['role']}",
            f"size={rec['size']}",
        ]
        if "authenticode_sha256" in rec:
            comment_parts.append(f"authenticode_sha256={rec['authenticode_sha256']}")
            comment_parts.append(f"machine={rec['machine']}")
            comment_parts.append(f"dll_characteristics={rec['dll_characteristics']}")
            comment_parts.append("sbat=" + " | ".join(rec["sbat"]))
            if rec.get("default_loader"):
                comment_parts.append(f"default_loader={rec['default_loader']}")
        elif "content" in rec:
            comment_parts.append(f"ucs2le_content={rec['content']}")

        packages.append(
            {
                "SPDXID": aid,
                "name": rec["name"],
                "versionInfo": f"{args.shim_version}-omarchy1",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "BSD-2-Clause-Patent",
                "licenseDeclared": "BSD-2-Clause-Patent",
                "supplier": "Organization: Omacom Foundation",
                "checksums": [{"algorithm": "SHA256", "checksumValue": rec["sha256"]}],
                "comment": "; ".join(comment_parts),
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": aid,
            }
        )
        relationships.append(
            {
                "spdxElementId": aid,
                "relationshipType": "GENERATED_FROM",
                "relatedSpdxElement": src_pkg_id,
            }
        )
        relationships.append(
            {
                "spdxElementId": base_pkg_id,
                "relationshipType": "BUILD_TOOL_OF",
                "relatedSpdxElement": aid,
            }
        )
        if rec["role"] in ("shim", "mokmanager", "fallback"):
            relationships.append(
                {
                    "spdxElementId": aid,
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": sbat_pkg_id,
                }
            )
        if rec["role"] == "shim":
            relationships.append(
                {
                    "spdxElementId": aid,
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": cert_pkg_id,
                }
            )

    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"omarchy-shim-{args.shim_version}-x86_64-aarch64",
        "documentNamespace": f"https://omarchy.org/spdx/shim-{args.shim_version}-omarchy-{args.debian_snapshot}",
        "creationInfo": {
            "created": created_iso,
            "creators": [
                "Organization: Omacom Foundation",
                "Tool: omarchy-shim-verify-and-sbom-1.0",
            ],
            "licenseListVersion": "3.25",
        },
        "comment": (
            f"Deterministic build BOM for Omarchy shim {args.shim_version} (x86_64 and aarch64). "
            f"Flags: POST_PROCESS_PE_FLAGS='-n -x', SBAT_AUTOMATIC_DATE={args.sbat_automatic_date}, "
            f"ENABLE_CODESIGN_EKU=off, OSLABEL=Omarchy, SOURCE_DATE_EPOCH={epoch}."
        ),
        "packages": packages,
        "relationships": relationships,
    }

    sbom_path = out_dir / "sbom.spdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"[OK] Generated deterministic SPDX 2.3 SBOM: {sbom_path} (sha256={sha256_file(sbom_path)}, packages={len(packages)})")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out-dir", required=True)
    p.add_argument("--vendor-cert", required=True)
    p.add_argument("--sbat-csv", required=True)
    p.add_argument("--sbatlevel-expected", required=True)
    p.add_argument("--toolchain-lock", required=True)
    p.add_argument("--base-image-ref", required=True)
    p.add_argument("--base-image-digest", required=True)
    p.add_argument("--debian-snapshot", required=True)
    p.add_argument("--shim-version", required=True)
    p.add_argument("--shim-sha256", required=True)
    p.add_argument("--shim-sha512", required=True)
    p.add_argument("--shim-pgp-fpr", required=True)
    p.add_argument("--shim-pgp-subkey", required=True)
    p.add_argument("--sbat-automatic-date", required=True)
    verify_and_build_sbom(p.parse_args())
    return 0


if __name__ == "__main__":
    sys.exit(main())
