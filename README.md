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

The public details of both your organization and the issuer of the EV certificate for signing `.cab` files with Microsoft Hardware
Dev Center File Signing Services:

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
Users install Omarchy on retail x86_64 and aarch64 systems from multiple hardware vendors. These systems ship with UEFI Secure
Boot enabled and trust Microsoft UEFI CA 2023. A Microsoft-signed shim lets users boot the live ISO and the installed system
without disabling Secure Boot or enrolling custom keys on each machine. Disabling Secure Boot can trigger BitLocker recovery on
Windows dual-boot systems.

*******************************************************************************
### Why are you unable to reuse shim from another distro that is already signed?
*******************************************************************************
Omarchy builds, packages, and signs its own Linux kernels, systemd-boot, and fwupd-efi. The respective packages are
`linux-omarchy`, `systemd-boot-omarchy-signed`, and `fwupd-efi-omarchy-signed` (public recipes at
https://github.com/omacom/omarchy-pkgs). Another distribution's shim embeds that distribution's vendor certificate and will not
verify Omarchy-signed bootloaders or kernels without per-machine MOK enrollment.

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
Yes. We build the binaries from `shim-16.1.tar.bz2` (https://github.com/rhboot/shim/releases/tag/16.1). `Dockerfile` checks its
SHA-256 and SHA-512 digests and verifies its detached PGP signature with `pjones.asc`.

*******************************************************************************
### URL for a repo that contains the exact code which was built to result in your binary:
*******************************************************************************
https://github.com/omacom/shim-review/tree/omacom-shim-x86_64-aarch64-20261224 (tag: `omacom-shim-x86_64-aarch64-20261224`)

*******************************************************************************
### What patches are being applied and why:
*******************************************************************************
None. We build the x86_64 and aarch64 binaries from the unmodified upstream `shim-16.1.tar.bz2` release tarball with our vendor CA
(`omarchy-root.der`), vendor SBAT CSV (`data/sbat.omarchy.csv`), and standard upstream `Makefile` variables:

- `VENDOR_CERT_FILE=/build/omarchy-root.der`
- `DEFAULT_LOADER='\\\\systemd-bootx64.efi'` (x86_64, embedded UTF-16 string `\\systemd-bootx64.efi`) and
  `DEFAULT_LOADER='\\\\systemd-bootaa64.efi'` (aarch64, embedded UTF-16 string `\\systemd-bootaa64.efi`)
- `POST_PROCESS_PE_FLAGS="-n -x"`
- `SBAT_AUTOMATIC_DATE=2025051000`
- `OSLABEL=Omarchy` (builds `BOOTX64.CSV` and `BOOTAA64.CSV`)
- `SOURCE_DATE_EPOCH=1795522430`

We leave `ENABLE_CODESIGN_EKU` unset (upstream default). Our leaf certificate for Boot signing chains to `omarchy-root.der` and
carries the Code Signing EKU (`1.3.6.1.5.5.7.3.3`).

*******************************************************************************
### Do you have the NX bit set in your shim? If so, is your entire boot stack NX-compatible and what testing have you done to ensure such compatibility?
*******************************************************************************
Yes. We build all six shim binaries with `POST_PROCESS_PE_FLAGS="-n -x"`, which sets `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` and
fails the build on any NX violation. All shim binaries and published downstream EFI payloads use 4 KiB section alignment and
contain no writable-executable (`W+X`) sections.

`DllCharacteristics` across the boot stack:

- `shimx64.efi`, `shimaa64.efi`, `mmx64.efi`, `mmaa64.efi`, `fbx64.efi`, `fbaa64.efi`: `0x0100`
- `systemd-bootx64.efi.signed`, `systemd-bootaa64.efi.signed` (systemd 262.2): `0x0160`
- `fwupdx64.efi.signed`, `fwupdaa64.efi.signed` (fwupd-efi 1.9): `0x0100`
- `linux-omarchy` `vmlinuz` (x86_64): `0x0100`
- `linux-omarchy-efi-signed` `vmlinuz.efi.signed` (aarch64, systemd-stub 262.2): `0x0160`

We tested the boot chain under QEMU with UEFI Secure Boot enabled. We used OVMF (`OVMF_CODE_4M.secboot.strictnx.fd`) and AAVMF
(`AAVMF_CODE.secboot.strictnx.fd`) from Debian `edk2` 2025.02-8+deb13u1. `EFI_MEMORY_ATTRIBUTE_PROTOCOL` had `HASMAP|NX` active.
We verified the page attributes `rw-`, `r-x`, and `r--` for every section.

We used a temporary key for `PK`, `KEK`, and `db` to sign test copies of `shimx64.efi` (SHA-256
`a6a96e786a81ef1aaa25462adf8b81bbae62bd69061ebb354cd68a7ac115af5d`) and `shimaa64.efi` (SHA-256
`ed62dcd4a3519599b645f2db818b906e68193a6b073382d90206fe367428dfb3`). Both binaries embed `omarchy-root.der`. We did not enroll
this certificate in UEFI `db`. All 14 test cases passed with the published Omarchy-signed packages from `pkgs.omarchy.org/edge`:

- Full boot chain (shim -> `systemd-boot-omarchy-signed` 262.2-1 -> `linux-omarchy` 1:7.3.10-6 on x86_64 and
  `linux-omarchy-efi-signed` 7.3-33 wrapping `linux-omarchy` 7.3.8-26 on aarch64) reached userspace on both architectures with
  `SecureBoot=1`, `lockdown=[integrity]`, `tainted=0`, and `SbatLevelRT=sbat,1,2025051000`.
- Tests on both architectures returned `Security Policy Violation` for unsigned systemd-boot, kernels with signatures from an
  untrusted key, and Omarchy-signed kernels with one byte changed.
- After we cleared NVRAM, `fbx64.efi` and `fbaa64.efi` used `BOOTX64.CSV` and `BOOTAA64.CSV`, respectively, to recreate
  `Boot0002 "Omarchy"` (`\EFI\omarchy\shimx64.efi` on x86_64, `\EFI\omarchy\shimaa64.efi` on aarch64). Both systems reached
  userspace with `SecureBoot=1`, `lockdown=[integrity]`, and `tainted=0`.
- `mmx64.efi`, `mmaa64.efi`, and published `fwupdx64.efi.signed` / `fwupdaa64.efi.signed` (`fwupd-efi-omarchy-signed` 1.9-1)
  passed signature verification against the embedded `omarchy-root.der` or test `db`. All four binaries ran with strict NX
  enforcement and no page faults or synchronous exceptions.

*******************************************************************************
### What exact implementation of Secure Boot in GRUB2 do you have? (Either Upstream GRUB2 shim_lock verifier or Downstream RHEL/Fedora/Debian/Canonical-like implementation)
*******************************************************************************
Not applicable. We do not use GRUB2.

*******************************************************************************
### Do you have fixes for all the following GRUB2 CVEs applied?
*******************************************************************************
Not applicable. We do not use GRUB2.

*******************************************************************************
### If shim is loading GRUB2 bootloader, and if these fixes have been applied, is the upstream global SBAT generation in your GRUB2 binary set to 5?
*******************************************************************************
Not applicable. We do not use GRUB2.

*******************************************************************************
### Were old shims hashes provided to Microsoft for verification and to be added to future DBX updates?
### Does your new chain of trust disallow booting old GRUB2 builds affected by the CVEs?
*******************************************************************************
This is our first shim submission. We have no previously signed shim, and we do not use GRUB2.

*******************************************************************************
### If your boot chain of trust includes a Linux kernel:
### Is upstream commit [1957a85b0032a81e6482ca4aab883643b8dae06e "efi: Restrict efivar_ssdt_load when the kernel is locked down"](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=1957a85b0032a81e6482ca4aab883643b8dae06e) applied?
### Is upstream commit [75b0cea7bf307f362057cc778efe89af4c615354 "ACPI: configfs: Disallow loading ACPI tables when locked down"](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=75b0cea7bf307f362057cc778efe89af4c615354) applied?
### Is upstream commit [eadb2f47a3ced5c64b23b90fd2a3463f63726066 "lockdown: also lock down previous kgdb use"](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=eadb2f47a3ced5c64b23b90fd2a3463f63726066) applied?
*******************************************************************************
Yes. Upstream Linux 7.3.x includes all three commits. We build the x86_64 kernel (`linux-omarchy` 1:7.3.10-6) and the aarch64
kernel (`linux-omarchy` 7.3.8-26, recipe `linux-omarchy-aarch64`) from this source.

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
lockdown patch (`0298-lockdown-early-acpi-checks.patch`). Together they enforce `LOCKDOWN_INTEGRITY_MAX` in `setup_arch()`
before `acpi_os_get_root_pointer()` and `acpi_table_upgrade()` run.

On aarch64, the kernel also carries Fedora kernel-ark patch `1120-efi-pass-secure-boot-mode-to-kernel-proper.patch`
(`c0e32bd42dd637adbc1b0ff8d97d610844865761`) and adapted Fedora kernel-ark patch
`1121-arm64-add-early-lockdown-for-secure-boot.patch` (based on `3af17d25e1a94698c525040748197a9c5a8fa277`). Its header describes
the fixes to types and `NULL` checks. The EFI stub passes Secure Boot state through the FDT `/chosen` node so early integrity
lockdown applies on aarch64 systems that use device trees or ACPI.

We tested kernel build 7.2.15-1 on a Dell XPS 14 in November 2026 with Secure Boot enabled. This build uses the same lockdown and
early ACPI options. With `lockdown=none` on the kernel command line, `/sys/kernel/security/lockdown` still showed `[integrity]`.
The kernel also refused unsigned modules, modules with an unknown signer, access to `/dev/mem`, MSR writes, `iopl(3)`, debugfs
writes, hibernation, `efivar_ssdt=`, loading ACPI tables through configfs, and ACPI table overrides from the initrd.

*******************************************************************************
### Do you build your signed kernel with additional local patches? What do they do?
*******************************************************************************
Yes. The following public directories contain all patches and kernel configurations:

- x86_64: https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/linux-omarchy
- aarch64: https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/linux-omarchy-aarch64

The only Secure Boot policy patches in these trees are the early lockdown patches listed above. The remaining patches include the
Arch Linux base patch set, patches for the BORE and ADIOS schedulers, and patches for hardware support (Intel/AMD/NVIDIA display
and power fixes on x86_64, and Qualcomm Snapdragon platform, DTB, and driver patches on aarch64). For kernel packages,
`bin/efi-sign-pkg` signs only `linux-omarchy` (x86_64) and `linux-omarchy-efi-signed` (aarch64).

*******************************************************************************
### Do you use an ephemeral key for signing kernel modules?
### If not, please describe how you ensure that one kernel build does not load modules built for another kernel.
*******************************************************************************
Yes. Each kernel build signs its in-tree modules on both architectures with a new ephemeral ECDSA key
(`CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"`) and discards it when the build finishes. We checked the published
`linux-omarchy` and `linux-omarchy-headers` packages on both architectures. None contain `certs/signing_key.pem`.

For each kernel release, the recipes `linux-omarchy-modules` and `linux-omarchy-aarch64-modules` build the out-of-tree module
packages (`linux-omarchy-nvidia-open` 620.85.02, proprietary `linux-omarchy-nvidia-580xx` 580.196.11, `linux-omarchy-ipu7` 1.0.6,
`linux-omarchy-v4l2loopback` 0.15.4, `linux-omarchy-openrazer` 3.12.5.20261128, and `linux-omarchy-xpadneo` 0.10.5 on x86_64, and
`linux-omarchy-nvidia-open` 620.85.02, `linux-omarchy-v4l2loopback` 0.15.4, and `linux-omarchy-xpadneo` 0.10.5 on aarch64). Each
package depends on an exact kernel `pkgver-pkgrel`. A dedicated Google Cloud HSM key signs these modules. The kernel embeds its
certificate (`certs/omarchy-modules.pem`) through `CONFIG_SYSTEM_TRUSTED_KEYS`. This certificate is separate from the Secure Boot
root CA (details at
https://github.com/omacom/omarchy-pkgs/blob/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/release/modules-ca/README.md).

Both kernel configurations disable `CONFIG_MODULE_FORCE_LOAD` and `CONFIG_MODVERSIONS`, requiring an exact `vermagic` match
including `UTS_RELEASE` (`7.3.10-6-omarchy`, `7.3.8-26-omarchy`). We increment `pkgrel` for each published kernel build. This
gives each release a distinct `UTS_RELEASE` and prevents modules from one release from loading on another. We revoke the
certificate in `certs/omarchy-modules.pem` through `CONFIG_SYSTEM_REVOCATION_KEYS`. Both kernels set
`CONFIG_SYSTEM_REVOCATION_LIST=y` and `CONFIG_SYSTEM_REVOCATION_KEYS=""`. We have not revoked a module signing key. If we detect a
compromise of the module signing key, we disable the Cloud HSM key, generate a replacement key, replace the certificate in
`certs/omarchy-modules.pem`, and add the compromised certificate to `CONFIG_SYSTEM_REVOCATION_KEYS` in a new kernel release.

The kernel verifies module signatures against `.secondary_trusted_keys`, which holds built-in keys (`CONFIG_SYSTEM_TRUSTED_KEYS`
plus the per-build ephemeral key) and accepts new keys at runtime only if a built-in key signs them
(`CONFIG_SECONDARY_TRUSTED_KEYRING_SIGNED_BY_BUILTIN=y`). We disable `CONFIG_INTEGRITY_MACHINE_KEYRING` and apply no `.platform`
keyring fallback patch, so neither MOK keys nor UEFI `db` keys can authorize kernel modules.

*******************************************************************************
### If you use vendor_db functionality of providing multiple certificates and/or hashes please briefly describe your certificate setup.
### If there are allow-listed hashes please provide exact binaries for which hashes are created via file sharing service, available in public with anonymous access for verification.
*******************************************************************************
Not used. We embed a single CA certificate via `VENDOR_CERT_FILE=/build/omarchy-root.der` and have no allow-listed binary hashes.

*******************************************************************************
### If you are re-using the CA certificate from your last shim binary, you will need to add the hashes of the previous GRUB2 binaries exposed to the CVEs mentioned earlier to vendor_dbx in shim. Please describe your strategy.
*******************************************************************************
This is our first shim submission. We use a new CA certificate.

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

`Dockerfile` pins the `linux/amd64` digest of `docker.io/library/debian:trixie` and installs the 186 package versions in
`toolchain.lock` from `http://snapshot.debian.org/archive/debian/20261124T000000Z` with APT GPG verification enabled. It verifies
SHA-256 digests of all local inputs (`pjones.asc`, `omarchy-root.der`, `data/sbat.omarchy.csv`), checks the SHA-256 and SHA-512
digests of `shim-16.1.tar.bz2`, and verifies its PGP signature with `gpgv` (pinning subkey
`02093E0D19DDE0F7DFFBB53C1FD3F540256A1372` and master key `B00B48BC731AA8840FED9FB0EED266B70F4FEF10`).

The build uses `make -j1` with `SOURCE_DATE_EPOCH=1795522430` to compile the six EFI binaries and generate `BOOTX64.CSV` and
`BOOTAA64.CSV`. Finally, it prints SHA-256 digests of the submitted files and the files from the new build, and aborts the build
if any `SHA256SUMS`, `diff -u`, or `cmp` check fails.

*******************************************************************************
### Which files in this repo are the logs for your build?
*******************************************************************************
`build.log` is the full `docker build --no-cache --progress=plain` output (`gcc` 14.2.0, `binutils` 2.44), including toolchain
installation, source verification, x86_64 and aarch64 builds, and byte-for-byte reproducibility checks.

*******************************************************************************
### What changes were made in the distro's secure boot chain since your SHIM was last signed?
*******************************************************************************
Not applicable. This is our first shim submission.

*******************************************************************************
### What is the SHA256 hash of your final shim binary?
*******************************************************************************
We will submit only `shimx64.efi` and `shimaa64.efi` to Microsoft Hardware Dev Center (Microsoft UEFI CA 2023):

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
(`BOOTX64.CSV`, `BOOTAA64.CSV`), and `toolchain.lock` are in `SHA256SUMS`. We sign copies of the four companion binaries with
Omarchy's Boot signing key before distribution.

*******************************************************************************
### How do you manage and protect the keys used in your shim?
*******************************************************************************
We generated the root CA key (RSA-4096) in a YubiHSM 2 FIPS (FIPS 140-3 Level 3) at an offline ceremony. The HSM stays offline in
a safe. We derive its authentication key and backup wrap key from a secret that we split among three Omacom Foundation custodians
with a 2-of-3 Shamir scheme. We encrypt each share to its custodian's FIPS hardware token. The token requires a PIN and physical
touch. The root CA signs only our Boot signing certificates.

We generated the Boot signing key (`O=Omacom Foundation, CN=Omarchy Secure Boot Signing 1`, RSA-4096, valid 2026-11-24 to
2029-11-24, Code Signing EKU) in Google Cloud HSM (FIPS 140-2 Level 3). The key is non-exportable. Only one service identity can
sign with this key. We log every signature. If we detect a compromise of the Boot signing key, we disable it in Cloud HSM, convene
custodians to issue a replacement Boot signing certificate from the offline YubiHSM root CA, and submit a new shim listing the
compromised leaf in `vendor_dbx`. We also coordinate an increase in the SBAT generation for `shim.omarchy` or a UEFI `dbx` update
to revoke earlier Microsoft-signed shims that still trust the compromised leaf. If we detect a compromise of the offline root CA
key, we generate a new root CA, submit a replacement shim, and coordinate UEFI `dbx` and `shim.omarchy` SBAT revocation of all
shims embedding the compromised root CA.

*******************************************************************************
### Do you use EV certificates as embedded certificates in the shim?
*******************************************************************************
No. We use our EV certificate only to sign the submission to Microsoft.

*******************************************************************************
### Are you embedding a CA certificate in your shim?
*******************************************************************************
Yes. It carries `X509v3 Basic Constraints: critical, CA:TRUE, pathlen:0` and
`X509v3 Key Usage: critical, Certificate Sign, CRL Sign`.

*******************************************************************************
### What certificates are embedded in your shim, and what are their key types and sizes?
*******************************************************************************
We embed one CA certificate (`omarchy-root.der` in this repository):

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
https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/systemd-stub-omarchy). The image
contains `systemd-stub`, the kernel, Qualcomm DTBs, and SMBIOS HWIDs. It has no `.cmdline` or `.initrd` sections:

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
Not applicable. We do not use GRUB2.

*******************************************************************************
### If you are using systemd-boot on arm64 or riscv, is the fix for [unverified Devicetree Blob loading](https://github.com/systemd/systemd/security/advisories/GHSA-6m6p-rjcq-334c) included?
*******************************************************************************
Yes. We build systemd-boot from upstream systemd 262.2, which includes the fix for `GHSA-6m6p-rjcq-334c`, which first appeared in
systemd 255. For aarch64 systems that use device trees (Qualcomm Snapdragon laptops), we embed the device trees in the signed
`linux-omarchy-efi-signed` PE image (`systemd-stub` + `.dtbauto` + `.hwids`) rather than loading external unsigned `.dtb` files.

*******************************************************************************
### What is the origin and full version number of your bootloader (GRUB2 or systemd-boot or other)?
*******************************************************************************
We build systemd-boot 262.2 (https://github.com/systemd/systemd/releases/tag/v262.2) from the unmodified upstream release tarball
using the recipe at
https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/systemd-boot-omarchy-signed
(package version 262.2-1). Our shim uses systemd-boot as its only bootloader.

*******************************************************************************
### If your shim launches any other components apart from your bootloader, please provide further details on what is launched.
*******************************************************************************
- `fwupd-efi` 1.9 (`fwupdx64.efi.signed` and `fwupdaa64.efi.signed`) for firmware updates through UEFI capsules. We build it from
  https://github.com/fwupd/fwupd-efi/releases/tag/1.9 with one upstream patch for the distribution SBAT generation
  (`0001-sbat-distro-generation.patch`, upstream `fwupd/fwupd-efi@82cdf4f71471034061656b0f9fb6f5a940fe3343`) via
  https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/fwupd-efi-omarchy-signed
  (package version 1.9-1).
- `mmx64.efi` / `mmaa64.efi` and `fbx64.efi` / `fbaa64.efi` from this shim 16.1 build. We sign the deployed copies with Omarchy's
  Boot signing key.

*******************************************************************************
### If your GRUB2 or systemd-boot launches any other binaries that are not the Linux kernel in SecureBoot mode, please provide further details on what is launched and how it enforces Secureboot lockdown.
*******************************************************************************
Omarchy's default `loader.conf` sets `auto-entries yes`, so systemd-boot detects and loads Windows Boot Manager
(`\EFI\Microsoft\Boot\bootmgfw.efi`) when present. systemd-boot verifies any non-Linux EFI binary through UEFI `LoadImage()`
against firmware `db` (or shim and MOK) and rejects unauthenticated binaries. For Omarchy, systemd-boot launches Omarchy-signed
Linux kernels (`linux-omarchy` EFI stub on x86_64, and `linux-omarchy-efi-signed` on aarch64) via BLS Type #1 entries, with an
external unauthenticated initramfs and `options` line on the ESP (`editor no` disables interactive boot-time editing). The signed
kernel enforces Secure Boot integrity lockdown regardless of changes to the ESP entry's `options` line or initramfs, and refuses
unsigned modules, `lockdown=` overrides, and ACPI table upgrades from the initrd.

*******************************************************************************
### How do the launched components prevent execution of unauthenticated code?
*******************************************************************************
UEFI firmware verifies shim against Microsoft UEFI CA 2023. To verify systemd-boot and fwupd-efi, shim uses `omarchy-root.der`,
UEFI `db`, or MOK. It also applies SBAT checks.

On x86_64, systemd-boot loads the signed `vmlinuz` EFI stub through shim's hooked `LoadImage()`. On aarch64, systemd-boot loads
the signed `vmlinuz.efi.signed` outer image (`systemd-stub`) through shim's hooked `LoadImage()`. `systemd-stub` then boots its
embedded authenticated `.linux` payload directly, suspending PE verification only for that inner payload. On both architectures,
the kernel enforces early integrity lockdown, module signature verification, and kexec signature verification regardless of the
kernel command line. Kernel lockdown protects kernel and firmware integrity, while an external initramfs from a BLS Type #1 entry
on the ESP can contain unauthenticated code that runs in userspace.

*******************************************************************************
### Does your shim load any loaders that support loading unsigned kernels (e.g. certain GRUB2 configurations)?
*******************************************************************************
No. Our shim uses systemd-boot 262.2 as its only bootloader. systemd-boot uses shim's UEFI `LoadImage()` verification for every PE
image it launches and rejects unauthenticated kernels.

*******************************************************************************
### What kernel are you using? Which patches and configuration does it include to enforce Secure Boot?
*******************************************************************************
Upstream Linux 7.3.x (`linux-omarchy` 1:7.3.10-6 on x86_64, `linux-omarchy` 7.3.8-26 on aarch64), built from
https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/linux-omarchy and
https://github.com/omacom/omarchy-pkgs/tree/43e267ec8597f17689bffdb34bb3ff3bb1d6ab77/pkgbuilds/linux-omarchy-aarch64, with
`CONFIG_EFI_STUB=y` and the lockdown, module signing, and kexec signature settings listed above, plus the early lockdown patches
(`0296-efi-secure-boot-lockdown.patch`, `0298-lockdown-early-acpi-checks.patch`, and on aarch64
`1120-efi-pass-secure-boot-mode-to-kernel-proper.patch` and `1121-arm64-add-early-lockdown-for-secure-boot.patch`).

*******************************************************************************
### What contributions have you made to help us review the applications of other applicants?
*******************************************************************************
Community reviews with static PE, SBAT, and certificate checks, Docker rebuilds (where host architecture allows), and QEMU
Secure Boot tests:

- `#597` Parted Magic shim 16.1 aa64: https://github.com/rhboot/shim-review/issues/597#issuecomment-8021262153
- `#603` Shim 16.1 for Memtest86+ (x86_64): https://github.com/rhboot/shim-review/issues/603#issuecomment-8021282098
- `#604` ZERODAY TECHNOLOGIES shim 16.1 for x86_64: https://github.com/rhboot/shim-review/issues/604#issuecomment-8021196413
- `#605` Shim 16.1 x86_64 for Ivanti: https://github.com/rhboot/shim-review/issues/605#issuecomment-8021219736

*******************************************************************************
### Add any additional information you think we may need to validate this shim signing application.
*******************************************************************************
- Revocation: for security fixes in `shim.omarchy`, `systemd-boot.omarchy`, `fwupd-efi.omarchy`, `systemd-stub.omarchy`, or
  `uki.omarchy`, we increment that component's SBAT generation and coordinate `sbatlevel` or UEFI `dbx` revocation with
  `rhboot/shim-review`. For x86_64 `linux-omarchy` `vmlinuz` (which carries no `.sbat` section), revocation uses `vendor_dbx` or
  UEFI `dbx` Authenticode hashes.
- Direct downloads for the tested signed second-stage and kernel packages:
  - x86_64:
    - https://pkgs.omarchy.org/edge/x86_64/systemd-boot-omarchy-signed-262.2-1-x86_64.pkg.tar.zst
    - https://pkgs.omarchy.org/edge/x86_64/fwupd-efi-omarchy-signed-1.9-1-x86_64.pkg.tar.zst
    - https://pkgs.omarchy.org/edge/x86_64/linux-omarchy-1:7.3.10-6-x86_64.pkg.tar.zst
  - aarch64:
    - https://pkgs.omarchy.org/edge/aarch64/systemd-boot-omarchy-signed-262.2-1-aarch64.pkg.tar.zst
    - https://pkgs.omarchy.org/edge/aarch64/fwupd-efi-omarchy-signed-1.9-1-aarch64.pkg.tar.zst
    - https://pkgs.omarchy.org/edge/aarch64/linux-omarchy-7.3.8-26-aarch64.pkg.tar.zst
    - https://pkgs.omarchy.org/edge/aarch64/linux-omarchy-efi-signed-7.3-33-aarch64.pkg.tar.zst
- Current package filenames in our pacman repositories are listed in https://pkgs.omarchy.org/edge/x86_64/omarchy.db and
  https://pkgs.omarchy.org/edge/aarch64/omarchy.db (the server disables directory listing; download `.pkg.tar.zst` files from the
  same directory as `omarchy.db`).

*******************************************************************************
### AI-assisted submission declaration
*******************************************************************************
Yes. Generative-AI tools assisted with research and drafting `Dockerfile`, QEMU strict-NX test scripts, and `README.md`.

Both security contacts, Krzysztof Wilczyński (primary) and Emir Beganovic (secondary), have reviewed and verified the entire
submission. Both understand the Secure Boot chain and build process, take full responsibility for the submission's correctness,
security, reproducibility, provenance, and license compliance, and will answer review questions directly.
