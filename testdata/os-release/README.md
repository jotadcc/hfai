# os-release fixtures

Verbatim `/etc/os-release` from the official Ubuntu base rootfs tarballs
(`https://cdimage.ubuntu.com/ubuntu-base/releases/<version>/release/ubuntu-base-<version>-base-amd64.tar.gz`),
captured 2026-11-27. No field was added, removed or reordered.

| File | Source tarball |
|---|---|
| `noble` | `ubuntu-base-24.04.5-base-amd64.tar.gz` |
| `questing` | `ubuntu-base-25.10-base-amd64.tar.gz` |
| `resolute` | `ubuntu-base-26.04.1-base-amd64.tar.gz` |
| `stonking` | `ubuntu-base-26.10-base-amd64.tar.gz` |

24.10 (oracular) and 25.04 (plucky) have no fixture here: both are rejected
end-of-life releases (`internal/distro`) and existing tests cover rejection
with the minimal `ID`/`VERSION_ID`/`VERSION_CODENAME` triple inline, not a
full captured image.
