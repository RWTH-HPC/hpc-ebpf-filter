# HPC eBPF filter

An eBPF LSM program to filter user actions on HPC systems.

The aim of this project is to provide mitigations for common privilege escalation exploits in the linux kernel, without requiring operators to disable user namespaces or reboot.

By default, only UIDs >= 1000 are filtered.

## iptables, nftables, iproute, other socket operations

The following socket-related operations get denied:

- iptables
- netlink operations for:
  - nftables
  - nflog
  - xfrm (ipsec)
  - any modifying NETLINK_ROUTE operation (`ip link | ip route ...`), including but not limited to:
    - creation of links and routes, excluding on loopback and veth (this keeps rootless podman networks working)
    - VLANs
    - tc, qdisc
    - ARP and nexthop settings
  - link creation requests with duplicate link-kind attributes, more than 32
    top-level attributes, or more than 8 linkinfo attributes are denied
- usage of AF_PACKET and the deprecated AF_INET + SOCK_PACKET
- usage of authencesn ciphers in AF_ALG - CVE-2026-31431
- attaching, replacing, or detaching reuseport BPF programs via `SO_ATTACH_REUSEPORT_CBPF`, `SO_ATTACH_REUSEPORT_EBPF`, or `SO_DETACH_REUSEPORT_BPF` - CVE-2026-52910
- converting IPv6 sockets to IPv4 via `setsockopt(fd, IPPROTO_IPV6, IPV6_ADDRFORM, ...)` - CVE-2026-143466
- enabling kTLS via `setsockopt(fd, SOL_TCP, TCP_ULP, "tls", ...)` (this denies attaching any TCP ULP, as the LSM hook cannot inspect the ULP name) - DirtyWrap
- usage of any address family that is not:
  - AF_UNSPEC
  - AF_UNIX
  - AF_INET
  - AF_INET6
  - AF_NETLINK
  - AF_IB
  - AF_XDP

## other misc operations

- ptrace-esque operations on dead processes - CVE-2026-46333
- DRM_IOCTL_GEM_CHANGE_HANDLE ioctl - CVE-2026-46215

# Installation

There are prebuilt container images available at `ghcr.io/rwth-hpc/hpc-ebpf-filter:$DISTRO`.  
See [Supported Distributions](#supported-distributions) for the distro tags.  
Execution requires root via `podman run --privileged=true ...`.

There are no prebuilt images for rocky-8.10 due to issues with getting a VM to boot in CI :/

# Usage

`hpc-ebpf-filter`

Execution requires root. The userspace component drops permissions after the eBPF programs are loaded.

Every filter rule is enabled by default. To relax selected rules, repeat
`--disable-rule` when starting the program, for example
`hpc-ebpf-filter --disable-rule packet-sockets --disable-rule netlink-route`.
`hpc-ebpf-filter --help` lists the accepted rule names; unknown names cause a
startup error. The options cannot be combined with `--unpin`. `--test-attach`
applies the selected policy while it tests loading and attaching, then exits
without pinning the links.

The selected policy is written to a BPF map before the programs attach. It
remains active with the pinned programs after userspace exits. Restart the
service with the new options to change the policy. `systemctl restart` stops
the previous loader process before starting the new one. The loader pins the
complete new generation before replacing the old pins. Both generations are
briefly attached during the switch, so the old policy can still deny operations
until its pins are removed. If an older loader is left running in parallel, its
open link file descriptors keep the old policy active until that process exits.
A zero disabled-rule mask keeps the built-in policy, including when the BPF
object is loaded without this userspace program.

Rule dependencies matter: disabling `af-alg-authencesn` alone does not permit
AF_ALG sockets while `socket-family-allowlist` is enabled. On Rocky 8,
`netlink-route` has no effect because that filter is not compiled in.
`packet-sockets` is separate from the family allowlist: disabling it permits
AF_PACKET even when the family allowlist remains enabled.

The filters remain active even when the userspace component exits!
They can be unloaded by terminating the userspace component and running
`hpc-ebpf-filter --unpin`.

On restart, the loader pins every new link in a staging directory before
replacing the active pin directory. If staging fails, the previous pinned
filter stays active. The loader also removes leftover staging or backup
directories after a successful restart or `--unpin`.
For exceptional manual cleanup, remove both `/sys/fs/bpf/hpc-ebpf-filter`
and any sibling `hpc-ebpf-filter-next-*` or `hpc-ebpf-filter-old-*` directories.

All denials are logged.

# Dependencies & compilation

## runtime

- libelf
- libz
- libzstd

## build

- headers for the above libraries
- bpftool
- libbpf
- clang with the bpf target enabled
- Rust >= 1.85.0

Build via `cargo build --release --locked`.  
See also [Supported Distributions](#supported-distributions) to compile for a specific distro kernel.

Note that you must either unset `CC` or export `CC=clang`.

# Compatibility

## Supported Distributions

The following distributions are currently tested:

- rocky-10.2
- rocky-10.1
- rocky-9.8
- rocky-9.7
- rocky-9.6
- ubuntu-26.04
- ubuntu-24.04

Rocky 8.10 is occasionally tested, but not covered in CI.

It is **strongly recommended** to build for the specific distribution via `RUSTFLAGS="--cfg distro=\"$DISTRO\"" cargo build --release --locked`, e.g. `RUSTFLAGS="--cfg distro=\"rocky-8.10\"" ...`.

## General

All of the above is compatible with Rocky9 kernels. Newer kernels will likely be compatible (please file issues!).

The filters always fail loudly - the userspace program will exit with an error on incompatible kernels.

Note that AF_ALG may be required in some cases - such as util-linux >= 2.38 https://github.com/util-linux/util-linux/pull/4334  
Operators are strongly encouraged to build their own util-linux package with the cryptoapi feature disabled.  
Otherwise, AF_ALG can be reenabled with `--disable-rule socket-family-allowlist --disable-rule af-alg-authencesn`. Disabling the family allowlist also permits
other otherwise blocked address families; a narrower AF_ALG exception would
require a separate rule.

## Rocky 8

There is limited support for Rocky8 kernels:

- NETLINK_ROUTE operations are no longer filtered to only allow read-only ops
- The CVE-2026-46333 mitigation won't permit dumping a SUID_DUMP_USER process
