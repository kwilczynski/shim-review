*******************************************************************************
### What organization or people are asking to have this signed?
*******************************************************************************
Organization name and website:
Omacom Foundation, https://omarchy.org

*******************************************************************************
### What's the legal data that proves the organization's genuineness?
The reviewers should be able to easily verify, that your organization is a legal entity, to prevent abuse.
Provide the information, which can prove the genuineness with certainty.
*******************************************************************************
Company/tax register entries or equivalent:

Omacom Foundation is a Delaware exempt corporation, file number `10750304`, incorporated on 27 August 2026.

- Public register lookup: https://icis.corp.delaware.gov/Ecorp/EntitySearch/NameSearch.aspx (search File Number `10750304` or Entity Name `Omacom Foundation`)
- Registered agent: Corporation Service Company, 251 Little Falls Drive, Wilmington, Delaware 19808, United States

The public details of both your organization and the issuer in the EV certificate used for signing .cab files at Microsoft Hardware Dev Center File Signing Services:

- **Issuer:** `C=US, ST=Texas, L=Houston, O=SSL Corp, CN=SSL.com EV Code Signing Intermediate CA RSA R3`
- **Subject:** `C=US, ST=California, L=Malibu, O=Omacom Foundation, serialNumber=10750304, CN=Omacom Foundation, businessCategory=Private Organization, jurisdictionST=Delaware, jurisdictionC=US`

*******************************************************************************
### What product or service is this for?
*******************************************************************************
Omarchy (https://omarchy.org), a desktop Linux distribution based on Arch Linux for `x86_64` and `aarch64` laptops and desktops.

*******************************************************************************
### What's the justification that this really does need to be signed for the whole world to be able to boot it?
*******************************************************************************
Omarchy is a general-purpose desktop Linux distribution installed by end users on retail `x86_64` and `aarch64` systems from many hardware vendors (Intel, AMD, NVIDIA, and Qualcomm Snapdragon laptops and desktops) that ship with UEFI Secure Boot enabled and trust the Microsoft UEFI CA 2023. Requiring end users to disable Secure Boot or enroll custom keys prevents out-of-the-box live ISO boot and installation (the Secure Boot live ISO path uses this shim to chainload the same signed `systemd-boot` and signed kernel; GRUB is never signed by Omarchy's CA), breaks Windows dual-boot setups, and blocks applications that require a standard Secure Boot chain of trust.

*******************************************************************************
### Why are you unable to reuse shim from another distro that is already signed?
*******************************************************************************
Omarchy builds, packages, and signs its own `linux-omarchy` kernels (with laptop hardware enablement, display/power quirks, and Qualcomm Snapdragon `aarch64` platform patches), `systemd-boot-omarchy-signed`, and `fwupd-efi-omarchy-signed` packages (public recipes at https://github.com/omacom/omarchy-pkgs). Another distribution's shim embeds that distribution's vendor certificate and will not verify Omarchy-signed bootloaders or kernels without per-machine MOK enrollment on every installation.

*******************************************************************************
### Who is the primary contact for security updates, etc.?
*******************************************************************************
- Name: Krzysztof Wilczyński
- Position: Head of Omarchy Kernel, Omacom Foundation; Linux kernel PCI co-maintainer (PCI Endpoint subsystem and native PCI host bridge/endpoint drivers)
- Email address: kw@omarchy.org
- PGP key fingerprint: `12D27D5D8C8E9BF1AABC7C7C7C64768D3DE334E7`
- File/keyserver location: https://keyserver.ubuntu.com/pks/lookup?search=0x12D27D5D8C8E9BF1AABC7C7C7C64768D3DE334E7&fingerprint=on&op=index

*******************************************************************************
### Who is the secondary contact for security updates, etc.?
*******************************************************************************
- Name: Emir Beganovic
- Position: Head of Infrastructure, Omacom Foundation
- Email address: emir@omarchy.org
- PGP key fingerprint: `082407ED623117EE4CCA6C89F547548EF8CEF133`
- File/keyserver location: https://keyserver.ubuntu.com/pks/lookup?search=0x082407ED623117EE4CCA6C89F547548EF8CEF133&fingerprint=on&op=index

*******************************************************************************
### Were these binaries created from the 16.1 shim release tar?
*******************************************************************************
Yes. `Dockerfile` downloads `shim-16.1.tar.bz2` and `shim-16.1.tar.bz2.asc` from https://github.com/rhboot/shim/releases/tag/16.1, verifies both the SHA-256 and SHA-512 digests, and validates the detached PGP signature with `gpgv` against `pjones.asc` (master key fingerprint `B00B48BC731AA8840FED9FB0EED266B70F4FEF10`).

*******************************************************************************
### URL for a repo that contains the exact code which was built to result in your binary:
*******************************************************************************
https://github.com/omacom/shim-review (tag: `[TBD: omacom-shim-YYYYMMDD]`)

*******************************************************************************
### What patches are being applied and why:
*******************************************************************************
None. Both `x86_64` and `aarch64` binaries are built from the unmodified upstream `shim-16.1.tar.bz2` release tarball with our vendor CA (`omarchy-root.der`), vendor SBAT CSV (`data/sbat.omarchy.csv`), and standard upstream `Makefile` variables:

- `VENDOR_CERT_FILE=/build/omarchy-root.der`
- `DEFAULT_LOADER='\\\\systemd-bootx64.efi'` (`x86_64`) and `DEFAULT_LOADER='\\\\systemd-bootaa64.efi'` (`aarch64`)
- `POST_PROCESS_PE_FLAGS="-n -x"`
- `ENABLE_CODESIGN_EKU=1`
- `SBAT_AUTOMATIC_DATE=2025051000`
- `SOURCE_DATE_EPOCH=1795522430`

*******************************************************************************
### Do you have the NX bit set in your shim? If so, is your entire boot stack NX-compatible and what testing have you done to ensure such compatibility?
*******************************************************************************
Yes. All six shim binaries (`shimx64.efi`, `shimaa64.efi`, `mmx64.efi`, `mmaa64.efi`, `fbx64.efi`, `fbaa64.efi`) are built with `POST_PROCESS_PE_FLAGS="-n -x"`, which sets `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (`DllCharacteristics = 0x0100`) and fails the build on any NX violation.

Every binary in our boot stack has `NX_COMPAT` set:

- `shimx64.efi`, `shimaa64.efi`, `mmx64.efi`, `mmaa64.efi`, `fbx64.efi`, `fbaa64.efi`: `DllCharacteristics = 0x0100`
- `systemd-bootx64.efi.signed`, `systemd-bootaa64.efi.signed` (systemd `262.2`): `DllCharacteristics = 0x0160`
- `fwupdx64.efi.signed`, `fwupdaa64.efi.signed` (fwupd-efi `1.9`): `DllCharacteristics = 0x0100`
- `linux-omarchy` `vmlinuz` (`x86_64`): `DllCharacteristics = 0x0100`
- `linux-omarchy-efi-signed` `vmlinuz.efi.signed` (`aarch64`, systemd-stub `262.2`): `DllCharacteristics = 0x0160`

End-to-end testing was performed under QEMU OVMF (`OVMF_CODE_4M.secboot.fd`) and AAVMF (`AAVMF_CODE.secboot.fd`) with UEFI Secure Boot and strict NX enforcement enabled, using a test PK/KEK/`db` key (with no Omarchy CA in UEFI `db`) signing `shimx64.efi` and `shimaa64.efi` while keeping the real `omarchy-root.der` embedded:

- Full boot chain (`shim` -> `systemd-boot` -> signed kernel) booted cleanly on both `x86_64` and `aarch64` with `SecureBoot=1`, `lockdown=[integrity]`, and untainted kernel state.
- Negative tests verified rejection of unsigned `systemd-boot`, kernels signed by an untrusted key, and 1-byte tampered kernels.
- Wiped-NVRAM recovery via `fbx64.efi` / `fbaa64.efi` and `BOOT{X64,AA64}.CSV` recreated the boot entry and booted cleanly.
- `mmx64.efi` launched cleanly under NX-enforcing firmware.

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
Yes. Both our `x86_64` (`linux-omarchy` `7.3.6`) and `aarch64` (`linux-omarchy-aarch64` `7.3.8`) kernels are built from upstream Linux `7.3.x`, which includes all three commits in mainline.

*******************************************************************************
### How does your signed kernel enforce lockdown when your system runs with Secure Boot enabled?
*******************************************************************************
Both `linux-omarchy` (`x86_64`) and `linux-omarchy-aarch64` (`aarch64`) enable:

- `CONFIG_SECURITY_LOCKDOWN_LSM=y`
- `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`
- `CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT=y`
- `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_ALL=y`, `CONFIG_MODULE_SIG_SHA512=y`
- `CONFIG_KEXEC_SIG=y`, `CONFIG_KEXEC_BZIMAGE_VERIFY_SIG=y` (`x86_64`), `CONFIG_KEXEC_IMAGE_VERIFY_SIG=y` (`aarch64`)

Both kernels carry Fedora's early Secure Boot lockdown patches (`0296-efi-secure-boot-lockdown.patch` and `0298-lockdown-early-acpi-checks.patch`) so `LOCKDOWN_INTEGRITY_MAX` is enforced early in `setup_arch()` before `acpi_table_upgrade()` whenever UEFI Secure Boot is enabled. On `aarch64`, the kernel also carries Fedora `kernel-ark` patch `1120-efi-pass-secure-boot-mode-to-kernel-proper.patch` (kernel-ark `c0e32bd42dd6`) and adapted Fedora `kernel-ark` patch `1121-arm64-add-early-lockdown-for-secure-boot.patch` (based on `3af17d25e1a9` with minor type and NULL-guard fixes documented in the patch header) so the EFI stub passes Secure Boot state via the FDT `/chosen` node and enforces early `integrity` lockdown on both DT and ACPI ARM64 systems.

*******************************************************************************
### Do you build your signed kernel with additional local patches? What do they do?
*******************************************************************************
Yes. All patches and kernel configurations are public in:

- `x86_64`: https://github.com/omacom/omarchy-pkgs/tree/master/pkgbuilds/linux-omarchy
- `aarch64`: https://github.com/omacom/omarchy-pkgs/tree/master/pkgbuilds/linux-omarchy-aarch64

The patchsets consist of the Arch Linux base patchset, CPU/I/O scheduler patches (BORE, ADIOS), desktop/laptop hardware enablement (Intel/AMD/NVIDIA display and power fixes, and Qualcomm Snapdragon laptop platform/DTB/driver patches on `aarch64`), and the early Secure Boot lockdown patches listed above. No patch weakens Secure Boot verification, kernel lockdown, module signature verification, or kexec signature verification.

*******************************************************************************
### Do you use an ephemeral key for signing kernel modules?
### If not, please describe how you ensure that one kernel build does not load modules built for another kernel.
*******************************************************************************
In-tree kernel modules are signed with an ephemeral per-build ECDSA key generated during each kernel build (`CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"`, `CONFIG_MODULE_SIG_ALL=y`, `CONFIG_MODULE_SIG_SHA512=y`) and discarded immediately after the build completes.

All in-tree and currently packaged out-of-tree kernel modules (`nvidia`, `ipu7`, `v4l2loopback`, `openrazer`, `xpadneo`) are signed during the kernel build with that ephemeral per-build key.

Both kernels also embed a dedicated Google Cloud HSM module signing certificate (`omarchy-modules.pem`) via `CONFIG_SYSTEM_TRUSTED_KEYS="certs/omarchy-modules.pem"` for split out-of-tree module packages built in lockstep against one exact kernel `pkgver-pkgrel`. With `CONFIG_MODVERSIONS` disabled, Linux enforces an exact `vermagic` match (including `UTS_RELEASE`, e.g. `7.3.6-18-omarchy`), preventing a module built for one kernel build from loading on another. `[TBD: confirm CONFIG_MODVERSIONS is disabled on aarch64 to match x86_64 before flipping public]`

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

The `Dockerfile` pins the `linux/amd64` digest of `docker.io/library/debian:trixie`, installs frozen toolchain packages from `http://snapshot.debian.org/archive/debian/20261124T000000Z`, downloads and verifies `shim-16.1.tar.bz2` (SHA-256, SHA-512, and PGP signature against `pjones.asc`), compiles all six `x86_64` and `aarch64` binaries serially (`make -j1`) with `SOURCE_DATE_EPOCH=1795522430`, and verifies both the submitted and freshly built binaries against `SHA256SUMS`.

*******************************************************************************
### Which files in this repo are the logs for your build?
*******************************************************************************
`build.log` contains the full `docker build --no-cache --progress=plain` output, covering package installation, tarball hash and PGP signature verification, compilation of all six `x86_64` and `aarch64` binaries, `post-process-pe`, and `sha256sum -c SHA256SUMS`.

*******************************************************************************
### What changes were made in the distro's secure boot chain since your SHIM was last signed?
*******************************************************************************
Skipped. This is our first shim submission.

*******************************************************************************
### What is the SHA256 hash of your final shim binary?
*******************************************************************************
Only `shimx64.efi` and `shimaa64.efi` will be submitted to Microsoft Hardware Dev Center (Microsoft UEFI CA 2023). The `mm*.efi` and `fb*.efi` files committed in this repository are the unsigned reproducible build outputs matching `SHA256SUMS`; their deployed copies are signed with Omarchy's Boot signing key before distribution.

```
9d3769023edf4b1e96d75330090100fe09833fa641a881a5be14baa8bd5f9b58  shimx64.efi
83a3e3f4d146b7708f92abc5d40f8c8749f9b024306122f104bb18b9f36805cb  shimaa64.efi
```

Full `SHA256SUMS` (including companion binaries):

```
9d3769023edf4b1e96d75330090100fe09833fa641a881a5be14baa8bd5f9b58  shimx64.efi
261502a80f63b0842e2d8f4569090404e301fdf385266870193402252334180e  mmx64.efi
958f48d0a818a5c6fc9f628a64787039fce49c9ea71146130d43cb6e554d8e5d  fbx64.efi
83a3e3f4d146b7708f92abc5d40f8c8749f9b024306122f104bb18b9f36805cb  shimaa64.efi
36de2e48f5a4a2b79f223cdc6bbebcd47aec4e7561c433c36997416f3eee8abb  mmaa64.efi
6e063b588b068202907010638ec0197b49aa037fbed4d652e98e5a516ae0b5bb  fbaa64.efi
```

*******************************************************************************
### How do you manage and protect the keys used in your shim?
*******************************************************************************
The root CA key (RSA-4096) was generated inside a YubiHSM 2 FIPS (FIPS 140-3 Level 3) at an offline ceremony. The HSM stays offline in a safe. Its authentication key and backup wrap key are derived from a 2-of-3 Shamir secret split among three named custodians. Each share is encrypted to that custodian's FIPS hardware token, which requires a PIN and physical touch. The root signs only our Boot signing certificates.

The Boot signing key (`O=Omacom Foundation, CN=Omarchy Secure Boot Signing 1`, RSA-4096, valid 2026-11-24 to 2029-11-24, Code Signing EKU) was generated inside Google Cloud HSM (FIPS 140-2 Level 3) and cannot be exported. Only one service identity can sign with it, and every signature is logged.

*******************************************************************************
### Do you use EV certificates as embedded certificates in the shim?
*******************************************************************************
No. Our EV certificate signs only the submission to Microsoft.

*******************************************************************************
### Are you embedding a CA certificate in your shim?
*******************************************************************************
Yes. It carries `X509v3 Basic Constraints: critical, CA:TRUE, pathlen:0` and `X509v3 Key Usage: critical, Certificate Sign, CRL Sign`.

*******************************************************************************
### What certificates are embedded in your shim, and what are their key types and sizes?
*******************************************************************************
One certificate, newly embedded (`omarchy-root.der`, SHA-256 `b9b3aef73dd1b80336f2ecd768a96d7697decbc1e22e23c6f9311c069c997307`): `O=Omacom Foundation, CN=Omarchy Secure Boot CA`, RSA 4096-bit, SHA-384, valid from `2026-11-24 12:13:50 UTC` to `2041-11-24 12:13:50 UTC` (15 years).

```
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            fe:cf:8a:b8:bc:ee:88:93:b9:bc:d2:71:39:9c:21:35
        Signature Algorithm: sha384WithRSAEncryption
        Issuer: O=Omacom Foundation, CN=Omarchy Secure Boot CA
        Validity
            Not Before: Nov 24 12:13:50 2026 GMT
            Not After : Nov 24 12:13:50 2041 GMT
        Subject: O=Omacom Foundation, CN=Omarchy Secure Boot CA
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (4096 bit)
                Modulus:
                    00:d2:c4:e3:e5:83:bf:f5:28:b0:6c:37:59:13:3b:
                    10:a3:6b:1b:60:6d:59:62:7b:a3:92:0d:5f:b5:c1:
                    75:cf:e0:9c:7b:8f:c7:c8:ee:d3:1a:b3:f6:c4:a5:
                    bd:6e:8d:84:39:62:e6:a8:ca:ad:bc:c1:98:15:8b:
                    4f:e4:31:d2:9e:20:23:18:68:d4:c7:30:d8:58:da:
                    d1:3c:aa:b1:a7:58:f0:d4:c3:75:41:29:3b:5f:2f:
                    30:fa:2a:ff:4c:d3:75:17:2c:fb:7e:75:c1:dc:d7:
                    b2:28:6e:e7:08:38:53:eb:13:eb:55:c5:e6:40:3a:
                    d5:d1:a9:b1:5a:b5:38:6f:10:d7:ec:f1:12:2a:d8:
                    e0:f7:4f:42:ab:1e:d0:d2:2f:13:16:36:f2:4f:5f:
                    93:8c:8c:e7:0d:c5:e2:fe:25:7c:aa:77:2b:88:da:
                    8f:3d:d9:dc:fe:9f:37:1f:39:3d:f2:af:d9:e3:74:
                    8c:89:d0:62:ff:33:17:16:00:51:20:e7:a1:1e:a9:
                    2e:75:95:94:4c:d9:5b:b4:90:ba:e4:b4:1d:48:13:
                    bb:72:e5:fe:46:30:5c:27:7d:8f:95:03:69:f4:1e:
                    e0:81:c1:b3:ad:ad:0d:b9:bb:25:22:e1:85:52:77:
                    79:66:3d:31:7a:31:98:35:00:ae:98:54:f0:c9:c9:
                    2f:71:1e:52:14:31:36:89:b8:96:64:88:f7:2e:3a:
                    b7:b1:01:20:61:fc:34:08:b5:d8:25:71:1c:80:bb:
                    c0:33:4d:e3:58:9b:d5:31:e0:37:f5:ec:c3:9a:42:
                    23:c4:40:09:ab:42:28:18:71:52:4a:5d:70:36:76:
                    ff:2e:dc:4e:41:b0:56:1a:e5:00:48:a1:41:9a:54:
                    b1:a2:70:1c:fd:16:54:fd:36:a3:91:92:75:31:4a:
                    de:e7:da:53:79:b1:04:50:74:ee:16:a9:c9:96:31:
                    33:64:e5:86:97:06:eb:29:bb:24:e6:db:d2:57:f4:
                    9e:a4:e4:14:9b:35:55:ac:9d:f1:3b:e8:c6:ad:aa:
                    2f:11:84:99:c5:ba:cd:9c:0d:e6:cc:1d:61:9b:fa:
                    5a:a2:a4:78:21:c3:2b:d0:d0:c7:c0:1e:b8:77:3a:
                    11:04:ed:9a:64:3e:94:67:3c:d4:51:9f:02:0f:37:
                    0b:1e:19:18:e2:92:14:78:7f:52:5e:b5:23:18:50:
                    92:b8:46:5c:6d:43:4e:76:0a:3e:47:9d:ef:35:0f:
                    1f:a5:c3:cb:93:c0:a8:9b:07:d8:15:0a:77:9c:1e:
                    e2:7f:a1:08:36:41:8d:8b:76:37:9b:ea:48:c7:94:
                    2e:68:38:02:6a:89:60:63:c7:87:f5:fa:ee:1d:c5:
                    ea:8f:c5
                Exponent: 65537 (0x10001)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:0
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier: 
                BF:0D:FE:2F:66:B2:67:C6:29:7D:87:45:54:E7:33:CE:AF:BF:CD:71
    Signature Algorithm: sha384WithRSAEncryption
    Signature Value:
        b9:52:36:43:e3:13:de:14:58:4f:d1:eb:ed:2f:db:7f:cc:f4:
        d9:54:c4:eb:92:33:83:0c:7a:82:aa:21:47:2a:0a:b1:27:fb:
        1b:6e:21:c8:a4:c7:9b:13:64:df:8b:e1:0a:f7:1e:52:eb:4a:
        30:e4:e9:75:22:0a:20:37:f8:8c:ac:be:b6:fd:ba:d6:16:1d:
        a7:a7:bc:de:8c:a1:65:2b:66:f4:2d:a1:a0:4a:bf:c2:47:33:
        41:dd:78:9d:2e:94:69:dd:3b:e2:a9:5f:37:27:f7:28:28:aa:
        c7:bd:a6:e3:ad:09:1f:3a:5b:1d:15:da:36:f0:3a:1b:0f:7c:
        04:6d:fb:76:89:d0:6a:d9:ac:b7:ae:a6:be:24:dd:5c:aa:c7:
        42:0e:ba:46:97:07:5e:06:45:aa:3f:72:e9:76:b1:de:39:36:
        ff:ab:7c:2d:91:4c:df:15:f0:7b:0e:bd:2c:9f:21:af:48:df:
        89:a8:92:21:1f:c7:ee:0f:b2:68:f2:da:0e:57:ae:a8:06:61:
        50:bc:0e:bc:16:e9:5b:4f:ab:28:6b:14:17:65:5f:5b:46:8f:
        b4:dd:b6:10:c3:2f:1d:74:86:c3:ed:3b:98:50:c2:82:3a:ad:
        34:b6:a3:ba:6d:04:e3:b4:e4:99:9f:72:be:25:0f:40:ce:ae:
        71:16:ed:eb:d7:43:0e:09:e3:62:6c:d2:f0:32:5f:79:80:3f:
        3a:70:6c:a1:15:fc:fd:6d:1a:49:b8:c3:ee:62:a6:56:21:b7:
        bb:b6:c3:7d:02:d6:88:a9:75:bd:5b:79:b0:05:46:f3:30:6e:
        60:9c:fa:d3:50:9d:1e:b7:74:6e:28:9f:06:c5:7a:13:98:4f:
        59:10:dd:61:4d:5c:d4:09:a3:01:42:a0:28:4e:91:af:04:3a:
        1b:71:83:ac:6e:b7:78:96:d0:7b:48:90:e2:b2:41:99:fe:58:
        92:9f:ab:fb:3b:ce:f0:d4:97:e5:b5:2d:57:c5:ec:f1:99:4d:
        eb:be:83:71:56:67:0a:08:1e:c6:cc:73:b0:84:33:64:82:16:
        1c:4b:62:4c:7d:df:e1:d2:4a:09:ae:2e:5b:0f:48:15:55:b4:
        65:24:52:0f:f8:54:c4:e4:2f:c5:9a:ee:e7:69:dd:58:06:df:
        75:65:a5:d9:7f:ef:c7:a7:5b:6d:2b:d3:b6:ec:43:ed:75:2a:
        ce:e7:bb:ab:17:49:17:d8:b8:e7:22:2d:8d:b4:78:9f:3c:26:
        ce:49:82:f9:c8:c9:4e:e3:d9:2b:f0:d0:f0:7a:78:17:f3:1c:
        81:4f:d8:b8:f6:ca:4a:3d:50:8a:94:cf:da:9a:52:30:3a:c0:
        73:68:36:75:4a:fc:65:76
```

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

`systemd-bootx64.efi.signed` and `systemd-bootaa64.efi.signed` (`systemd-boot-omarchy-signed` `262.2-1`):

```
sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
systemd-boot,1,The systemd Developers,systemd,262,https://systemd.io/
systemd-boot.omarchy,1,Omarchy,systemd-boot-omarchy-signed,262.2-1,https://omarchy.org
```

`fwupdx64.efi.signed` and `fwupdaa64.efi.signed` (`fwupd-efi-omarchy-signed` `1.9-1`):

```
sbat,1,UEFI shim,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
fwupd-efi,2,Firmware update daemon,fwupd-efi,1.9,https://github.com/fwupd/fwupd-efi
fwupd-efi.omarchy,1,Omarchy,fwupd-efi-omarchy-signed,1.9-1,https://omarchy.org
```

`vmlinuz.efi.signed` on `aarch64` (`linux-omarchy-efi-signed` `7.3-26`, built from https://github.com/omacom/omarchy-pkgs/tree/master/pkgbuilds/linux-omarchy-efi-signed and https://github.com/omacom/omarchy-pkgs/tree/master/pkgbuilds/systemd-stub-omarchy; `systemd-stub`-wrapped kernel with embedded Qualcomm DTBs and SMBIOS HWIDs, no embedded `.cmdline` or `.initrd`):

```
sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
systemd-stub,1,The systemd Developers,systemd,262,https://systemd.io/
systemd-stub.omarchy,1,Omarchy,systemd-stub-omarchy,262.2-2,https://omarchy.org
uki,1,UKI,uki,1,https://uapi-group.org/specifications/specs/unified_kernel_image/
uki.omarchy,1,Omarchy,linux-omarchy-efi-signed,7.3-26,https://omarchy.org
```

*******************************************************************************
### If shim is loading GRUB2 bootloader, which modules are built into your signed GRUB2 image?
*******************************************************************************
Skipped. We do not use GRUB2.

*******************************************************************************
### If you are using systemd-boot on arm64 or riscv, is the fix for [unverified Devicetree Blob loading](https://github.com/systemd/systemd/security/advisories/GHSA-6m6p-rjcq-334c) included?
*******************************************************************************
Yes. We build `systemd-boot` from upstream systemd `262.2`, which includes the fix for `GHSA-6m6p-rjcq-334c` (fixed in systemd `255`). Additionally, on `aarch64` device-tree hardware (Qualcomm Snapdragon laptops), device trees are bundled inside the signed `linux-omarchy-efi-signed` PE image (`systemd-stub` + `.dtbauto` + `.hwids`) rather than loaded as external unsigned `.dtb` files.

*******************************************************************************
### What is the origin and full version number of your bootloader (GRUB2 or systemd-boot or other)?
*******************************************************************************
Upstream `systemd-boot` `262.2` (https://github.com/systemd/systemd/releases/tag/v262.2), built unmodified from the upstream release tarball via https://github.com/omacom/omarchy-pkgs/tree/master/pkgbuilds/systemd-boot-omarchy-signed (package version `262.2-1`). `systemd-boot` is the only bootloader chained by our shim.

*******************************************************************************
### If your shim launches any other components apart from your bootloader, please provide further details on what is launched.
*******************************************************************************
- `fwupd-efi` `1.9` (`fwupdx64.efi.signed` and `fwupdaa64.efi.signed`) for UEFI capsule firmware updates, built from upstream https://github.com/fwupd/fwupd-efi/releases/tag/1.9 with a single upstream SBAT distro-generation patch (`0001-sbat-distro-generation.patch`, upstream `fwupd/fwupd-efi@82cdf4f71471034061656b0f9fb6f5a940fe3343`) via https://github.com/omacom/omarchy-pkgs/tree/master/pkgbuilds/fwupd-efi-omarchy-signed (package version `1.9-1`).
- `mmx64.efi` / `mmaa64.efi` and `fbx64.efi` / `fbaa64.efi` from this `shim` `16.1` build (committed unsigned in this repository for reproducibility; deployed copies are signed with Omarchy's Boot signing key before distribution).

*******************************************************************************
### If your GRUB2 or systemd-boot launches any other binaries that are not the Linux kernel in SecureBoot mode, please provide further details on what is launched and how it enforces Secureboot lockdown.
*******************************************************************************
Omarchy's default `loader.conf` sets `auto-entries yes`, so `systemd-boot` also auto-discovers and chainloads Windows Boot Manager (`\EFI\Microsoft\Boot\bootmgfw.efi`) when present for dual-boot. Any non-Linux EFI binary launched by `systemd-boot` is verified through UEFI `LoadImage()` against firmware `db` (or shim / MOK where applicable), so unauthenticated EFI binaries are rejected. For Omarchy itself, `systemd-boot` only launches Omarchy-signed Linux kernels (`linux-omarchy` EFI stub on `x86_64`, and `linux-omarchy-efi-signed` `systemd-stub`-wrapped kernel with embedded DTBs on `aarch64`) via BLS Type #1 entries.

*******************************************************************************
### How do the launched components prevent execution of unauthenticated code?
*******************************************************************************
UEFI firmware verifies `shim` (`shimx64.efi` / `shimaa64.efi`) against the Microsoft UEFI CA 2023. `shim` verifies `systemd-boot` and `fwupd-efi` against the embedded Omarchy Secure Boot CA (requiring Code Signing EKU and SBAT checks, alongside standard UEFI `db` and MOK trust) and hooks `LoadImage()` (and installs `EFI_SHIM_LOCK_PROTOCOL`). `systemd-boot` `262.2` launches the Linux kernel PE image through shim 16's hooked `LoadImage()`, rejecting unauthenticated or tampered kernels. Under BLS Type #1 entries, `systemd-boot` loads an unauthenticated external initramfs and `options` line from the ESP (`editor no` in `loader.conf` prevents interactive boot-time editing; both initramfs and command line are measured into TPM PCRs 9 and 12), and the signed Linux kernel enforces early `integrity` lockdown automatically from UEFI Secure Boot state regardless of kernel command line, requiring signed kernel modules and signed kexec images and blocking ACPI table overrides.

*******************************************************************************
### Does your shim load any loaders that support loading unsigned kernels (e.g. certain GRUB2 configurations)?
*******************************************************************************
No. Our shim chains only to `systemd-boot` `262.2`, which relies on UEFI Secure Boot / `shim` verification for every launched PE image and does not support bypassing Secure Boot to boot an unauthenticated kernel.

*******************************************************************************
### What kernel are you using? Which patches and configuration does it include to enforce Secure Boot?
*******************************************************************************
Upstream Linux `7.3.x` (`linux-omarchy` `7.3.6` on `x86_64`, `linux-omarchy-aarch64` `7.3.8` on `aarch64`), built from https://github.com/omacom/omarchy-pkgs/tree/master/pkgbuilds/linux-omarchy and https://github.com/omacom/omarchy-pkgs/tree/master/pkgbuilds/linux-omarchy-aarch64, configured with `CONFIG_EFI_STUB=y`, `CONFIG_SECURITY_LOCKDOWN_LSM=y`, `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`, `CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT=y`, `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_ALL=y`, `CONFIG_MODULE_SIG_SHA512=y`, `CONFIG_KEXEC_SIG=y`, `CONFIG_KEXEC_BZIMAGE_VERIFY_SIG=y` (`x86_64`), and `CONFIG_KEXEC_IMAGE_VERIFY_SIG=y` (`aarch64`), plus Fedora's early Secure Boot lockdown patches (`0296`, `0298`, and on `aarch64` `1120`, `1121`).

*******************************************************************************
### What contributions have you made to help us review the applications of other applicants?
*******************************************************************************
None yet.

*******************************************************************************
### Add any additional information you think we may need to validate this shim signing application.
*******************************************************************************
- Both `x86_64` and `aarch64` are submitted together in this single review as recommended in `docs/submitting.md`.
- `ENABLE_CODESIGN_EKU=1` is enabled; our Boot signing leaf certificate chains to `omarchy-root.der` and carries the Code Signing EKU (`1.3.6.1.5.5.7.3.3`).
- `SBAT_AUTOMATIC_DATE=2025051000` sets the automatic SBAT revocation baseline for `shim` `16.1`.
- Signed second-stage and kernel packages can be fetched from our pacman repositories via https://pkgs.omarchy.org/edge/x86_64/omarchy.db and https://pkgs.omarchy.org/edge/aarch64/omarchy.db (directory listing is disabled; each `omarchy.db` lists the `.pkg.tar.zst` filenames served under the same path prefix).

*******************************************************************************
### AI-assisted submission declaration
*******************************************************************************
[TBD: confirm before making this repository public per docs/ai-assisted-submissions.md: state whether generative-AI tools assisted with any material, and confirm that Emir Beganovic has reviewed and understands the entire submission, is responsible for its correctness, security, reproducibility, provenance, and license compliance, and will answer review questions directly.]
