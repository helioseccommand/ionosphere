<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ionosphere-banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/ionosphere-banner-light.png">
    <img alt="HELIOSPHERE SECURITY IONOSPHERE" src="assets/ionosphere-banner-dark.png" width="100%">
  </picture>
</p>

# ionosphere

Memory-safe C11 + Fil-C policed DNS server and transparent L4 (`SO_ORIGINAL_DST`) egress gateway
for isolated workloads (`x86_64`-first, `aarch64`-safe).

- **License:** [GPL-3.0-only](LICENSE)
- **Contract:** [docs/CONTRACT.md](docs/CONTRACT.md)
- **Minimal dependencies:** Uses direct Linux `AF_NETLINK` UAPI headers (`Linux-syscall-note`) with
  no external netfilter libraries.
