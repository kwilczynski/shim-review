*******************************************************************************
### What organization or people are asking to have this signed?
*******************************************************************************
Organization name and website:
Omacom Foundation, https://omarchy.org

*******************************************************************************
### What's the legal data that proves the organization's genuineness?
*******************************************************************************
Company/tax register entries or equivalent:

Omacom Foundation is a Delaware exempt corporation, file number `10750304`, incorporated on 27 August 2026.

- Public register lookup: https://icis.corp.delaware.gov/Ecorp/EntitySearch/NameSearch.aspx (search File Number `10750304` or
  Entity Name `Omacom Foundation`)
- Registered agent: Corporation Service Company, 251 Little Falls Drive, Wilmington, Delaware 19808, United States

The public details of both your organization and the issuer in the EV certificate used for signing .cab files at Microsoft
Hardware Dev Center File Signing Services:

- **Issuer:** `C=US, ST=Texas, L=Houston, O=SSL Corp, CN=SSL.com EV Code Signing Intermediate CA RSA R3`
- **Subject:** `C=US, ST=California, L=Malibu, O=Omacom Foundation, serialNumber=10750304, CN=Omacom Foundation,
  businessCategory=Private Organization, jurisdictionST=Delaware, jurisdictionC=US`

*******************************************************************************
### What product or service is this for?
*******************************************************************************
Omarchy (https://omarchy.org), a desktop Linux distribution based on Arch Linux for x86_64 and aarch64 laptops and desktops.

*******************************************************************************
### What's the justification that this really does need to be signed for the whole world to be able to boot it?
*******************************************************************************
Omarchy is installed on retail x86_64 and aarch64 systems from multiple hardware vendors that ship with UEFI Secure Boot enabled
and trust the Microsoft UEFI CA 2023. A Microsoft-signed shim lets users boot both the live ISO and the installed system with
Secure Boot enabled, without disabling Secure Boot (which triggers BitLocker recovery on Windows dual-boot systems) or enrolling
custom keys on each machine.

*******************************************************************************
### Why are you unable to reuse shim from another distro that is already signed?
*******************************************************************************
Omarchy builds, packages, and signs its own kernels (`linux-omarchy`), `systemd-boot-omarchy-signed`, and
`fwupd-efi-omarchy-signed` packages (public recipes at https://github.com/omacom/omarchy-pkgs). Another distribution's shim embeds
that distribution's vendor certificate and will not verify Omarchy-signed bootloaders or kernels without per-machine MOK
enrollment.

*******************************************************************************
### Who is the primary contact for security updates, etc.?
*******************************************************************************
- Name: Krzysztof Wilczyński
- Position: Head of Omarchy Kernel, Omacom Foundation; Linux kernel PCI co-maintainer
- Email address: kw@omarchy.org
- PGP key fingerprint: `12D27D5D8C8E9BF1AABC7C7C7C64768D3DE334E7`
- File/keyserver location: `kwilczynski.asc` in this repository and
  https://keyserver.ubuntu.com/pks/lookup?search=0x12D27D5D8C8E9BF1AABC7C7C7C64768D3DE334E7&fingerprint=on&op=index

*******************************************************************************
### Who is the secondary contact for security updates, etc.?
*******************************************************************************
- Name: Emir Beganovic
- Position: Head of Infrastructure, Omacom Foundation
- Email address: emir@omarchy.org
- PGP key fingerprint: `082407ED623117EE4CCA6C89F547548EF8CEF133` (cross-signed by `12D27D5D8C8E9BF1AABC7C7C7C64768D3DE334E7`)
- File/keyserver location: `ebeganovic.asc` in this repository and
  https://keyserver.ubuntu.com/pks/lookup?search=0x082407ED623117EE4CCA6C89F547548EF8CEF133&fingerprint=on&op=index

*******************************************************************************
### Were these binaries created from the 16.1 shim release tar?
*******************************************************************************
Yes. Built from `shim-16.1.tar.bz2` (https://github.com/rhboot/shim/releases/tag/16.1), verified in `Dockerfile` against SHA-256,
SHA-512, and its detached PGP signature with `pjones.asc` (pinning both signing subkey `02093E0D19DDE0F7DFFBB53C1FD3F540256A1372`
and master key `B00B48BC731AA8840FED9FB0EED266B70F4FEF10`).

*******************************************************************************
### URL for a repo that contains the exact code which was built to result in your binary:
*******************************************************************************
https://github.com/omacom/shim-review/tree/omacom-shim-x86_64-aarch64-20261224 (tag: `omacom-shim-x86_64-aarch64-20261224`)

*******************************************************************************
### What patches are being applied and why:
*******************************************************************************
None. Both x86_64 and aarch64 binaries are built from the unmodified upstream `shim-16.1.tar.bz2` release tarball with our vendor
CA (`omarchy-root.der`), vendor SBAT CSV (`data/sbat.omarchy.csv`), and standard upstream `Makefile` variables:

- `VENDOR_CERT_FILE=/build/omarchy-root.der`
- `DEFAULT_LOADER='\\\\systemd-bootx64.efi'` (x86_64, embedded UTF-16 string `\\systemd-bootx64.efi`) and
  `DEFAULT_LOADER='\\\\systemd-bootaa64.efi'` (aarch64, embedded UTF-16 string `\\systemd-bootaa64.efi`)
- `POST_PROCESS_PE_FLAGS="-n -x"`
- `SBAT_AUTOMATIC_DATE=2025051000`
- `OSLABEL=Omarchy` (builds `BOOTX64.CSV` and `BOOTAA64.CSV`)
- `SOURCE_DATE_EPOCH=1795522430`

`ENABLE_CODESIGN_EKU` is left unset (upstream default).

*******************************************************************************
### Do you have the NX bit set in your shim? If so, is your entire boot stack NX-compatible and what testing have you done to ensure such compatibility?
*******************************************************************************
Yes. All six shim binaries are built with `POST_PROCESS_PE_FLAGS="-n -x"`, which sets `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` and
fails the build on any NX violation. All shim binaries and published downstream EFI payloads use 4 KiB section alignment and
contain no writable-executable (`W+X`) sections.

`DllCharacteristics` across the boot stack:

- `shimx64.efi`, `shimaa64.efi`, `mmx64.efi`, `mmaa64.efi`, `fbx64.efi`, `fbaa64.efi`: `0x0100`
- `systemd-bootx64.efi.signed`, `systemd-bootaa64.efi.signed` (systemd 262.2): `0x0160`
- `fwupdx64.efi.signed`, `fwupdaa64.efi.signed` (fwupd-efi 1.9): `0x0100`
- `linux-omarchy` `vmlinuz` (x86_64): `0x0100`
- `linux-omarchy-efi-signed` `vmlinuz.efi.signed` (aarch64, systemd-stub 262.2): `0x0160`

End-to-end testing was performed under QEMU OVMF (`OVMF_CODE_4M.secboot.strictnx.fd`) and AAVMF (`AAVMF_CODE.secboot.strictnx.fd`,
Debian `edk2 2025.02-8+deb13u1`, with `EFI_MEMORY_ATTRIBUTE_PROTOCOL` `HASMAP|NX` active and strict W^X `rw-`/`r-x`/`r--` section
page attributes verified) with UEFI Secure Boot enabled. A throwaway test PK/KEK/`db` key (without Omarchy's CA in UEFI `db`)
signed temporary test copies of `shimx64.efi` (SHA-256 `a6a96e786a81ef1aaa25462adf8b81bbae62bd69061ebb354cd68a7ac115af5d`) and
`shimaa64.efi` (SHA-256 `ed62dcd4a3519599b645f2db818b906e68193a6b073382d90206fe367428dfb3`) while keeping the real
`omarchy-root.der` embedded and testing against live HSM-signed packages from `pkgs.omarchy.org/edge`:

- Full boot chain (shim -> systemd-boot 262.2-1 -> signed `linux-omarchy` 7.3.8-1 on x86_64 and `linux-omarchy-efi-signed` 7.3-27
  / 7.3.8-23 on aarch64) reached userspace on both x86_64 and aarch64 with `SecureBoot=1`, `lockdown=[integrity]`, `tainted=0`,
  and `SbatLevelRT=sbat,1,2025051000`.
- Negative tests on both architectures confirmed `Security Policy Violation` rejection of unsigned systemd-boot, kernels signed by
  an untrusted key, and 1-byte tampered Omarchy-signed kernels.
- Wiped-NVRAM recovery via `fbx64.efi` / `fbaa64.efi` and `BOOTX64.CSV` / `BOOTAA64.CSV` recreated `Boot0002 "Omarchy"`
  (`\EFI\omarchy\shimx64.efi` on x86_64, `\EFI\omarchy\shimaa64.efi` on aarch64) and booted cleanly to `SecureBoot=1`,
  `lockdown=[integrity]`, `tainted=0` on both architectures.
- `mmx64.efi`, `mmaa64.efi`, and live HSM-signed `fwupdx64.efi.signed` / `fwupdaa64.efi.signed` (`fwupd-efi` 1.9-1) verified
  against embedded `omarchy-root.der` / test `db` and launched cleanly under strict NX enforcement with zero
  page-fault/synchronous exceptions.

*******************************************************************************
### What exact implementation of Secure Boot in GRUB2 do you have? (Either Upstream GRUB2 shim_lock verifier or Downstream RHEL/Fedora/Debian/Canonical-like implementation)
*******************************************************************************
Skipped. We do not use GRUB2.

*******************************************************************************
### Do you have fixes for all the following GRUB2 CVEs applied?
*******************************************************************************
Skipped. We do not use GRUB2.

*******************************************************************************
### If shim is loading GRUB2 bootloader, and if these fixes have been applied, is the upstream global SBAT generation in your GRUB2 binary set to 5?
*******************************************************************************
Skipped. We do not use GRUB2.

*******************************************************************************
### Were old shims hashes provided to Microsoft for verification and to be added to future DBX updates?
### Does your new chain of trust disallow booting old GRUB2 builds affected by the CVEs?
*******************************************************************************
This is our first shim submission; we have no previously signed shim, and we do not use GRUB2.

*******************************************************************************
### If your boot chain of trust includes a Linux kernel:
### Is upstream commit [1957a85b0032a81e6482ca4aab883643b8dae06e "efi: Restrict efivar_ssdt_load when the kernel is locked down"](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=1957a85b0032a81e6482ca4aab883643b8dae06e) applied?
### Is upstream commit [75b0cea7bf307f362057cc778efe89af4c615354 "ACPI: configfs: Disallow loading ACPI tables when locked down"](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=75b0cea7bf307f362057cc778efe89af4c615354) applied?
### Is upstream commit [eadb2f47a3ced5c64b23b90fd2a3463f63726066 "lockdown: also lock down previous kgdb use"](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=eadb2f47a3ced5c64b23b90fd2a3463f63726066) applied?
*******************************************************************************
Yes. Both our x86_64 (`linux-omarchy` 1:7.3.10-6) and aarch64 (`linux-omarchy` 7.3.8-26, built from the `linux-omarchy-aarch64`
recipe) kernels are built from upstream Linux 7.3.x, which includes all three commits in mainline.

*******************************************************************************
### How does your signed kernel enforce lockdown when your system runs with Secure Boot enabled?
*******************************************************************************
Both x86_64 and aarch64 `linux-omarchy` kernels enable:

- `CONFIG_SECURITY_LOCKDOWN_LSM=y`
- `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`
- `CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT=y`
- `CONFIG_IMA_ARCH_POLICY=y`
- `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_ALL=y`, `CONFIG_MODULE_SIG_SHA512=y`
- `# CONFIG_MODULE_FORCE_LOAD is not set`
- `CONFIG_KEXEC_SIG=y`, `CONFIG_KEXEC_BZIMAGE_VERIFY_SIG=y` (x86_64), `CONFIG_KEXEC_IMAGE_VERIFY_SIG=y` (aarch64)

Both kernels carry Fedora's early Secure Boot lockdown patch (`0296-efi-secure-boot-lockdown.patch`) and Omarchy's early ACPI
lockdown check patch (`0298-lockdown-early-acpi-checks.patch`, written by Krzysztof Wilczyński, adding
`security_locked_down_early()` for `acpi_os_get_root_pointer()` and `acpi_table_upgrade()`) so `LOCKDOWN_INTEGRITY_MAX` is
enforced early in `setup_arch()` before `acpi_table_upgrade()` whenever UEFI Secure Boot is enabled. On aarch64, the kernel also
carries Fedora kernel-ark patch `1120-efi-pass-secure-boot-mode-to-kernel-proper.patch` (kernel-ark
`c0e32bd42dd637adbc1b0ff8d97d610844865761`) and adapted Fedora kernel-ark patch
`1121-arm64-add-early-lockdown-for-secure-boot.patch` (based on `3af17d25e1a94698c525040748197a9c5a8fa277` with minor type and
NULL-guard fixes documented in the patch header) so the EFI stub passes Secure Boot state via the FDT `/chosen` node and enforces
early integrity lockdown on both DT and ACPI ARM64 systems.

Bare-metal verification on a Dell XPS 14 with Secure Boot enabled confirmed `/sys/kernel/security/lockdown` remains `[integrity]`
even when `lockdown=none` is passed on the kernel command line, and refused unsigned/unknown-signer modules, `/dev/mem`, MSR
writes, `iopl(3)`, debugfs writes, hibernation, `efivar_ssdt=`, configfs ACPI table loads, and initrd ACPI table overrides.

*******************************************************************************
### Do you build your signed kernel with additional local patches? What do they do?
*******************************************************************************
Yes. All patches and kernel configurations are public in:

- x86_64: https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/linux-omarchy
- aarch64: https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/linux-omarchy-aarch64

The patchsets consist of the Arch Linux base patchset, CPU/I/O scheduler patches (BORE, ADIOS), desktop/laptop hardware enablement
(Intel/AMD/NVIDIA display and power fixes, and Qualcomm Snapdragon laptop platform/DTB/driver patches on aarch64), and the early
Secure Boot lockdown patches listed above. No patch weakens Secure Boot verification, kernel lockdown, module signature
verification, or kexec signature verification.

*******************************************************************************
### Do you use an ephemeral key for signing kernel modules?
### If not, please describe how you ensure that one kernel build does not load modules built for another kernel.
*******************************************************************************
Yes, for all in-tree modules. Every in-tree module on both architectures is built and signed during the kernel build with an
ephemeral per-build ECDSA key (`CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"`, `CONFIG_MODULE_SIG_ALL=y`,
`CONFIG_MODULE_SIG_SHA512=y`) that is discarded immediately after the build completes. Published `linux-omarchy` and
`linux-omarchy-headers` packages on both architectures are verified not to ship `certs/signing_key.pem`.

Out-of-tree module packages (`nvidia-open` 620.85.02, proprietary `nvidia-580xx` 580.196.11, `ipu7`, `v4l2loopback`, `openrazer`,
`xpadneo` on x86_64; `nvidia-open` 620.85.02, `v4l2loopback`, `xpadneo` on aarch64) are built in separate lockstep recipes
(`linux-omarchy-modules` and `linux-omarchy-aarch64-modules`), each pinned to an exact kernel `pkgver-pkgrel` dependency and
signed by an independent Google Cloud HSM module-signing key (`certs/omarchy-modules.pem`, separate from the embedded Secure Boot
Root CA; details at
https://github.com/omacom/omarchy-pkgs/blob/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/release/modules-ca/README.md) embedded via
`CONFIG_SYSTEM_TRUSTED_KEYS`. Both architectures disable `CONFIG_MODULE_FORCE_LOAD` (`# CONFIG_MODULE_FORCE_LOAD is not set`) and
`CONFIG_MODVERSIONS` (`# CONFIG_MODVERSIONS is not set`), requiring an exact `vermagic` match including `UTS_RELEASE` (e.g.
`7.3.10-6-omarchy`, `7.3.8-26-omarchy`) rather than symbol-CRC matching. Revocation of `omarchy-modules.pem`, if ever required, is
handled via `CONFIG_SYSTEM_REVOCATION_KEYS` (`CONFIG_SYSTEM_REVOCATION_LIST=y`, currently `""` because no module signing key has
been revoked). On compromise, we disable the Cloud HSM key, generate a replacement module signing key, replace
`certs/omarchy-modules.pem` in `CONFIG_SYSTEM_TRUSTED_KEYS`, and add the compromised certificate to
`CONFIG_SYSTEM_REVOCATION_KEYS` in a new kernel release.

Only built-in kernel keys verify module signatures: `CONFIG_INTEGRITY_MACHINE_KEYRING` is not set, no `.platform` keyring
module-signature fallback patch is carried, and `CONFIG_SECONDARY_TRUSTED_KEYRING_SIGNED_BY_BUILTIN=y` prevents runtime additions
to `.secondary_trusted_keys` unless signed by a built-in key. Thus neither MOK keys nor UEFI `db` keys can authorize kernel
modules.

*******************************************************************************
### If you use vendor_db functionality of providing multiple certificates and/or hashes please briefly describe your certificate setup.
### If there are allow-listed hashes please provide exact binaries for which hashes are created via file sharing service, available in public with anonymous access for verification.
*******************************************************************************
Not used. We embed a single CA certificate via `VENDOR_CERT_FILE=omarchy-root.der` and have no allow-listed binary hashes.

*******************************************************************************
### If you are re-using the CA certificate from your last shim binary, you will need to add the hashes of the previous GRUB2 binaries exposed to the CVEs mentioned earlier to vendor_dbx in shim. Please describe your strategy.
*******************************************************************************
This is our first application and uses a newly generated CA certificate.

*******************************************************************************
### Is the Dockerfile in your repository the recipe for reproducing the building of your shim binary?
*******************************************************************************
Yes. Run either:

```bash
docker build --no-cache --progress=plain -t omarchy-shim .
```

or:

```bash
podman build --no-cache -t omarchy-shim .
```

`Dockerfile` pins the `linux/amd64` digest of `docker.io/library/debian:trixie`, installs frozen toolchain packages from
`http://snapshot.debian.org/archive/debian/20261124T000000Z` (APT GPG signature enforcement enabled, all 197 installed package
versions locked in `toolchain.lock`), pins the SHA-256 of every local build input (`pjones.asc`, `omarchy-root.der`,
`data/sbat.omarchy.csv`, `sbatlevel.expected.txt`, `scripts/verify_and_sbom.py`), downloads and verifies `shim-16.1.tar.bz2`
(SHA-256, SHA-512, and `gpgv` signature pinning both subkey and master fingerprint), compiles all six x86_64 and aarch64 EFI
binaries plus `BOOTX64.CSV` and `BOOTAA64.CSV` serially (`make -j1`) with `SOURCE_DATE_EPOCH=1795522430`, runs fail-closed
PE/NX/SBAT/`.sbatlevel`/`.vendor_cert`/`DEFAULT_LOADER` verification (`scripts/verify_and_sbom.py`) and generates a deterministic
SPDX 2.3 SBOM (`sbom.spdx.json`), prints explicit SHA-256 digests of both submitted and newly-built artifacts, and verifies
`SHA256SUMS` plus byte-for-byte identity (`diff -u` / `cmp`) across all binaries, CSVs, `toolchain.lock`, and `sbom.spdx.json`.

*******************************************************************************
### Which files in this repo are the logs for your build?
*******************************************************************************
`build.log` contains the full `docker build --no-cache --progress=plain` output, covering frozen package installation, toolchain
versions (`gcc 14.2.0`, `binutils 2.44`), input and tarball hash/PGP verification, compilation of all six EFI binaries plus
`BOOTX64.CSV` and `BOOTAA64.CSV`, `post-process-pe`, fail-closed PE/SBAT/cert checks, deterministic SPDX 2.3 SBOM generation,
explicit SHA-256 listings, and byte-for-byte reproducibility verification.

*******************************************************************************
### What changes were made in the distro's secure boot chain since your SHIM was last signed?
*******************************************************************************
Skipped. This is our first shim submission.

*******************************************************************************
### What is the SHA256 hash of your final shim binary?
*******************************************************************************
Only `shimx64.efi` and `shimaa64.efi` will be submitted to Microsoft Hardware Dev Center (Microsoft UEFI CA 2023):

```
a6a96e786a81ef1aaa25462adf8b81bbae62bd69061ebb354cd68a7ac115af5d  shimx64.efi
ed62dcd4a3519599b645f2db818b906e68193a6b073382d90206fe367428dfb3  shimaa64.efi
```

PE Authenticode SHA-256 (matching `sbsign` 8-byte alignment):

```
a7d4bcb81421b2356cbea243fdc4664c96187adc9262fd05e7c9bbb1d903cd96  shimx64.efi
95ba7986c502eb998186066e37955256881e6d1111eba27aa80535998d3d3658  shimaa64.efi
```

Hashes for the four unsigned companion binaries (`mmx64.efi`, `fbx64.efi`, `mmaa64.efi`, `fbaa64.efi`), fallback CSVs
(`BOOTX64.CSV`, `BOOTAA64.CSV`), `toolchain.lock`, and `sbom.spdx.json` are in `SHA256SUMS`; deployed copies of those four
companion binaries are signed with Omarchy's Boot signing key before distribution.

*******************************************************************************
### How do you manage and protect the keys used in your shim?
*******************************************************************************
The root CA key (RSA-4096) was generated inside a YubiHSM 2 FIPS (FIPS 140-3 Level 3) at an offline ceremony. The HSM stays
offline in a safe. Its authentication key and backup wrap key are derived from a 2-of-3 Shamir secret split among three named
custodians: David Heinemeier Hansson (Founder and President), Emir Beganovic (Head of Infrastructure), and Krzysztof Wilczyński
(Head of Omarchy Kernel). Each share is encrypted to that custodian's FIPS hardware token, which requires a PIN and physical
touch. The root signs only our Boot signing certificates.

The Boot signing key (`O=Omacom Foundation, CN=Omarchy Secure Boot Signing 1`, RSA-4096, valid 2026-11-24 to 2029-11-24, Code
Signing EKU) was generated inside Google Cloud HSM (FIPS 140-2 Level 3) and cannot be exported. Only one service identity can sign
with it, and every signature is logged. If the Boot signing key is compromised, we disable it in Cloud HSM, convene custodians to
issue a replacement Boot signing certificate from the offline YubiHSM root CA, and submit an updated shim with the compromised
leaf certificate in `vendor_dbx` (and coordinate a UEFI `dbx` update if required).

*******************************************************************************
### Do you use EV certificates as embedded certificates in the shim?
*******************************************************************************
No. Our EV certificate signs only the submission to Microsoft.

*******************************************************************************
### Are you embedding a CA certificate in your shim?
*******************************************************************************
Yes. It carries `X509v3 Basic Constraints: critical, CA:TRUE, pathlen:0` and
`X509v3 Key Usage: critical, Certificate Sign, CRL Sign`.

*******************************************************************************
### What certificates are embedded in your shim, and what are their key types and sizes?
*******************************************************************************
One newly embedded CA certificate (`omarchy-root.der` in this repository):

- Subject / Issuer: `O=Omacom Foundation, CN=Omarchy Secure Boot CA`
- Serial: `fe:cf:8a:b8:bc:ee:88:93:b9:bc:d2:71:39:9c:21:35`
- Key / Signature: RSA 4096-bit, `sha384WithRSAEncryption`
- Validity: `2026-11-24 12:13:50 UTC` to `2041-11-24 12:13:50 UTC` (15 years)
- Extensions: `CA:TRUE, pathlen:0` (critical), `Certificate Sign, CRL Sign` (critical)
- Subject Key Identifier: `BF:0D:FE:2F:66:B2:67:C6:29:7D:87:45:54:E7:33:CE:AF:BF:CD:71`
- Certificate SHA-256: `b9b3aef73dd1b80336f2ecd768a96d7697decbc1e22e23c6f9311c069c997307`

*******************************************************************************
### Do you add a vendor-specific SBAT entry to the SBAT section in each binary that supports SBAT metadata ( GRUB2, fwupd, fwupdate, systemd-boot, systemd-stub, shim + all child shim binaries )?
### Please provide the exact SBAT entries for all binaries you are booting directly through shim.
*******************************************************************************
Yes.

`shimx64.efi`, `shimaa64.efi`, `mmx64.efi`, `mmaa64.efi`, `fbx64.efi`, `fbaa64.efi`:

```
sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
shim,4,UEFI shim,shim,1,https://github.com/rhboot/shim
shim.omarchy,1,Omacom Foundation,shim,16.1,https://omarchy.org
```

`systemd-bootx64.efi.signed` and `systemd-bootaa64.efi.signed` (`systemd-boot-omarchy-signed` 262.2-1):

```
sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
systemd-boot,1,The systemd Developers,systemd,262,https://systemd.io/
systemd-boot.omarchy,1,Omarchy,systemd-boot-omarchy-signed,262.2-1,https://omarchy.org
```

`fwupdx64.efi.signed` and `fwupdaa64.efi.signed` (`fwupd-efi-omarchy-signed` 1.9-1):

```
sbat,1,UEFI shim,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
fwupd-efi,2,Firmware update daemon,fwupd-efi,1.9,https://github.com/fwupd/fwupd-efi
fwupd-efi.omarchy,1,Omarchy,fwupd-efi-omarchy-signed,1.9-1,https://omarchy.org
```

`vmlinuz.efi.signed` on aarch64 (`linux-omarchy-efi-signed` 7.3-33, built from
https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/linux-omarchy-efi-signed and
https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/systemd-stub-omarchy;
`systemd-stub`-wrapped kernel with embedded Qualcomm DTBs and SMBIOS HWIDs, no embedded `.cmdline` or `.initrd`):

```
sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
systemd-stub,1,The systemd Developers,systemd,262,https://systemd.io/
systemd-stub.omarchy,1,Omarchy,systemd-stub-omarchy,262.2-2,https://omarchy.org
uki,1,UKI,uki,1,https://uapi-group.org/specifications/specs/unified_kernel_image/
uki.omarchy,1,Omarchy,linux-omarchy-efi-signed,7.3-33,https://omarchy.org
```

`vmlinuz` on x86_64 (`linux-omarchy`) boots via the Linux EFI stub directly without `systemd-stub` and carries no `.sbat` section
(`CONFIG_EFI_SBAT_FILE=""`).

*******************************************************************************
### If shim is loading GRUB2 bootloader, which modules are built into your signed GRUB2 image?
*******************************************************************************
Skipped. We do not use GRUB2.

*******************************************************************************
### If you are using systemd-boot on arm64 or riscv, is the fix for [unverified Devicetree Blob loading](https://github.com/systemd/systemd/security/advisories/GHSA-6m6p-rjcq-334c) included?
*******************************************************************************
Yes. We build systemd-boot from upstream systemd 262.2, which includes the fix for `GHSA-6m6p-rjcq-334c` (fixed in systemd 255).
On aarch64 device-tree hardware (Qualcomm Snapdragon laptops), device trees are bundled inside the signed
`linux-omarchy-efi-signed` PE image (`systemd-stub` + `.dtbauto` + `.hwids`) rather than loaded as external unsigned `.dtb` files.

*******************************************************************************
### What is the origin and full version number of your bootloader (GRUB2 or systemd-boot or other)?
*******************************************************************************
Upstream systemd-boot 262.2 (https://github.com/systemd/systemd/releases/tag/v262.2), built unmodified from the upstream release
tarball via
https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/systemd-boot-omarchy-signed
(package version `262.2-1`). systemd-boot is the only bootloader chained by our shim.

*******************************************************************************
### If your shim launches any other components apart from your bootloader, please provide further details on what is launched.
*******************************************************************************
- `fwupd-efi` 1.9 (`fwupdx64.efi.signed` and `fwupdaa64.efi.signed`) for UEFI capsule firmware updates, built from
  https://github.com/fwupd/fwupd-efi/releases/tag/1.9 with one upstream SBAT distro-generation patch
  (`0001-sbat-distro-generation.patch`, upstream `fwupd/fwupd-efi@82cdf4f71471034061656b0f9fb6f5a940fe3343`) via
  https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/fwupd-efi-omarchy-signed
  (`1.9-1`).
- `mmx64.efi` / `mmaa64.efi` and `fbx64.efi` / `fbaa64.efi` from this shim 16.1 build (deployed copies signed with Omarchy's Boot
  signing key).

*******************************************************************************
### If your GRUB2 or systemd-boot launches any other binaries that are not the Linux kernel in SecureBoot mode, please provide further details on what is launched and how it enforces Secureboot lockdown.
*******************************************************************************
Omarchy's default `loader.conf` sets `auto-entries yes`, so systemd-boot auto-discovers and chainloads Windows Boot Manager
(`\EFI\Microsoft\Boot\bootmgfw.efi`) when present for dual-boot. Any non-Linux EFI binary launched by systemd-boot is verified
through UEFI `LoadImage()` against firmware `db` (or shim / MOK where applicable), rejecting unauthenticated EFI binaries. For
Omarchy itself, systemd-boot launches Omarchy-signed Linux kernels (`linux-omarchy` EFI stub on x86_64, and
`linux-omarchy-efi-signed` on aarch64) via BLS Type #1 entries, with an external unauthenticated initramfs and `options` line on
the ESP (`editor no` disables interactive boot-time editing). Even if an ESP entry's `options` line or initramfs is modified, the
signed kernel still enforces Secure Boot integrity lockdown and refuses unsigned modules, `lockdown=` overrides, and initrd ACPI
table upgrades.

*******************************************************************************
### How do the launched components prevent execution of unauthenticated code?
*******************************************************************************
UEFI firmware verifies shim against Microsoft UEFI CA 2023, and shim verifies systemd-boot and fwupd-efi against our embedded CA
(with SBAT checks, alongside UEFI `db` and MOK). systemd-boot loads the signed Linux kernel through shim's hooked `LoadImage()`,
and the kernel enforces early integrity lockdown, module signature verification, and kexec signature verification regardless of
kernel command line.

*******************************************************************************
### Does your shim load any loaders that support loading unsigned kernels (e.g. certain GRUB2 configurations)?
*******************************************************************************
No. Shim chains only to systemd-boot 262.2, which verifies every launched PE image through UEFI Secure Boot / shim and cannot boot
an unauthenticated kernel.

*******************************************************************************
### What kernel are you using? Which patches and configuration does it include to enforce Secure Boot?
*******************************************************************************
Upstream Linux 7.3.x (`linux-omarchy` 1:7.3.10-6 on x86_64, `linux-omarchy` 7.3.8-26 on aarch64), built from
https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/linux-omarchy and
https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/linux-omarchy-aarch64, with
`CONFIG_EFI_STUB=y` and the Secure Boot lockdown, module signing, kexec signing, and early lockdown patches listed above
(`0296-efi-secure-boot-lockdown.patch`, `0298-lockdown-early-acpi-checks.patch`, and on aarch64
`1120-efi-pass-secure-boot-mode-to-kernel-proper.patch` and `1121-arm64-add-early-lockdown-for-secure-boot.patch`).

*******************************************************************************
### What contributions have you made to help us review the applications of other applicants?
*******************************************************************************
None yet.

*******************************************************************************
### Add any additional information you think we may need to validate this shim signing application.
*******************************************************************************
- Both x86_64 and aarch64 are submitted together in this single review as recommended in `docs/submitting.md`.
- `ENABLE_CODESIGN_EKU` is left unset (upstream default); our Boot signing leaf certificate chains to `omarchy-root.der` and
  carries the Code Signing EKU (`1.3.6.1.5.5.7.3.3`).
- `SBAT_AUTOMATIC_DATE=2025051000` sets the automatic SBAT revocation baseline for shim 16.1 (verified against
  `sbatlevel.expected.txt`).
- Revocation: for security fixes in `shim.omarchy`, `systemd-boot.omarchy`, `fwupd-efi.omarchy`, `systemd-stub.omarchy`, or
  `uki.omarchy`, we increment that component's SBAT generation and coordinate `sbatlevel` or UEFI `dbx` revocation with
  `rhboot/shim-review`. For x86_64 `linux-omarchy` `vmlinuz` (which carries no `.sbat` section), revocation uses `vendor_dbx` or
  UEFI `dbx` Authenticode hashes.
- `toolchain.lock` locks all 197 Debian Trixie snapshot packages used in the container build, and `sbom.spdx.json` provides a
  deterministic SPDX 2.3 bill of materials verified byte-for-byte during `docker build`.
- Signed second-stage and kernel packages can be fetched from our pacman repositories via
  https://pkgs.omarchy.org/edge/x86_64/omarchy.db and https://pkgs.omarchy.org/edge/aarch64/omarchy.db (directory listing is
  disabled; each `omarchy.db` lists the `.pkg.tar.zst` filenames served under the same path prefix).

*******************************************************************************
### AI-assisted submission declaration
*******************************************************************************
Yes. Generative-AI tools assisted with research, drafting and refining `Dockerfile`, `scripts/verify_and_sbom.py`,
`tests/test_verify_and_sbom.py`, QEMU strict-NX test scripts, and `README.md`.

Both security contacts, Krzysztof Wilczyński (primary) and Emir Beganovic (secondary), have reviewed, verified, and signed off on
the entire submission, including `README.md`, `Dockerfile`, verification scripts, build artifacts, and test results. Both
understand the full Secure Boot chain and build process, take full responsibility for its correctness, security, reproducibility,
provenance, and license compliance, and will answer all review questions directly.
