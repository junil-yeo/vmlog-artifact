# Host kernel for the artifact evaluation

Linux 6.6.120, the Ubuntu mainline build (`kernel.ubuntu.com/mainline/v6.6.120/amd64`).
The container's KVM and flusher modules are built for exactly this kernel.
`host-setup.sh` fetches the packages from the mainline archive; they are also
attached to this repository's release `host-kernel-6.6.120`, in case the
archive stops serving this build.

| file | what it is | needed on |
|---|---|---|
| `linux-image-unsigned-…-generic` | the kernel | the host |
| `linux-modules-…-generic` | its drivers | the host |
| `linux-headers-…-generic`, `linux-headers-…_all` | its headers | rebuilding the image only |
| `CHECKSUMS` | the archive's own checksums (SHA-1 and SHA-256 lines) | |

Built with gcc-13 (Ubuntu 24.04's default); `MODULE_SIG_FORCE` is off, so the
artifact's unsigned modules load once Secure Boot is off.

Installing by hand (what `host-setup.sh` does):

```bash
awk 'length($1) == 64' CHECKSUMS | sha256sum -c --ignore-missing
sudo dpkg -i linux-modules-*.deb linux-image-unsigned-*.deb
sudo reboot     # pick "Advanced options" -> "Linux 6.6.120-0606120-generic"
uname -r        # 6.6.120-0606120-generic
```

The headers are not installed on the host, so DKMS modules (nvidia, VirtualBox,
...) are not built for this kernel; they stay available under the host's usual
kernel.
