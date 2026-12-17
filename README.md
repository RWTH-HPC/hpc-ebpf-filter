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
  - any modifying NETLINK_ROUTE operation (`ip link | ip route ...`; see the
    [EL8 limitation](#rockyalma-810)), including but not limited to:
    - creation of links and routes, excluding on loopback and veth (this keeps rootless podman networks working)
    - VLANs
    - tc, qdisc
    - ARP and nexthop settings
- usage of AF_PACKET and the deprecated AF_INET + SOCK_PACKET
- usage of authencesn ciphers in AF_ALG - CVE-2026-31431
- attaching classic BPF reuseport programs via `setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, ...)` - CVE-2026-52910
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

Rocky Linux 8.10 and AlmaLinux 8.10 require a local build; see
[Rocky/Alma 8.10](#rockyalma-810).

# Usage

`hpc-ebpf-filter`

Execution requires root. The userspace component drops permissions after the eBPF programs are loaded.

The filters remain active even when the userspace component exits!
They can be unloaded by terminating the userspace component and running `hpc-ebpf-filter --unpin` or `rm -rf /sys/fs/bpf/hpc-ebpf-filter`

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

Rocky Linux 8.10 and AlmaLinux 8.10 use the `rocky-8.10` build profile and
have [additional requirements and policy limitations](#rockyalma-810).

It is **strongly recommended** to build for the specific distribution via `RUSTFLAGS="--cfg distro=\"$DISTRO\"" cargo build --release --locked`, e.g. `RUSTFLAGS="--cfg distro=\"rocky-9.8\"" ...`.

## General

All of the above is compatible with Rocky9 kernels. Newer kernels will likely be compatible (please file issues!).

The filters always fail loudly - the userspace program will exit with an error on incompatible kernels.

Note that AF_ALG may be required in some cases - such as util-linux >= 2.38 https://github.com/util-linux/util-linux/pull/4334  
Operators are strongly encouraged to build their own util-linux package with the cryptoapi feature disabled.  
Otherwise, AF_ALG can be reenabled by modifying [filter.bpf.c:deny_socket_create](src/bpf/filter.bpf.c) accordingly.

## Rocky/Alma 8.10

Build the filter on the target system against its running, updated 8.10
kernel. The kernel must provide `/sys/kernel/btf/vmlinux` and list `bpf` in
`/sys/kernel/security/lsm`. Both distributions use the `rocky-8.10` profile;
prebuilt container images are not available for it. This profile has been
validated on x86-64 only.

```sh
CC=clang RUSTFLAGS='--cfg distro="rocky-8.10"' cargo build --release --locked
sudo ./target/release/hpc-ebpf-filter --test-attach
```

Run the attach test on each target kernel before deploying the filter. If you
reuse the source tree after changing kernels, run `cargo clean` before building
so that `vmlinux.h` is regenerated from the new kernel's BTF. On EL8,
`bpftool feature probe kernel` can report the LSM program type as unavailable
even when the filter attaches; use `--test-attach` as the compatibility check.

The 8.10 profile has these policy limitations:

- `NETLINK_ROUTE` messages are not filtered.
- The ptrace rule denies access to tasks without an `mm`, including tasks
  previously marked `SUID_DUMP_USER`.
