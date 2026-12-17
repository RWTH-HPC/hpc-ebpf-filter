#!/usr/bin/env bash
set -euo pipefail

latest_installed_kernel() {
    # DNF installs the new kernel alongside the GA image's kernel. `sort -V`
    # orders `553.el8_10` after `553.199.1.el8_10`, which is incorrect here.
    rpm -q --qf '%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n' kernel-core \
        | sort -k1,1nr | awk 'NR == 1 { print $2 }'
}

case "${1:-}" in
    update-kernel)
        # Install the update offered by the configured Rocky 8.10 mirrors.
        # The checksum-verified cloud image starts with the GA kernel; log
        # the kernel version actually selected by this run.
        df -h /
        free_kib=$(df -Pk / | awk 'NR == 2 { print $4 }')
        test "$free_kib" -ge 4194304
        dnf -y --refresh --setopt=install_weak_deps=False upgrade \
            kernel kernel-core kernel-modules
        dnf -y --setopt=install_weak_deps=False install bpftool grubby
        df -h /
        latest=$(latest_installed_kernel)
        test -f "/boot/vmlinuz-${latest}"
        grubby --set-default "/boot/vmlinuz-${latest}"
        test "$(grubby --default-kernel)" = "/boot/vmlinuz-${latest}"
        echo "Selected kernel: ${latest}"
        ;;
    test-filter)
        dnf -y --enablerepo=powertools --setopt=install_weak_deps=False install \
            bpftool clang llvm rust cargo gcc make pkgconf-pkg-config \
            elfutils-libelf-devel zlib-devel libzstd-devel python3 util-linux
        df -h /
        rustc --version
        cargo --version
        clang --version
        python3 --version

        cd "$(dirname "$0")/.."
        export CARGO_BUILD_JOBS=1
        export CARGO_INCREMENTAL=0
        export CARGO_PROFILE_DEV_DEBUG=0
        export CC=clang
        export RUSTFLAGS='--cfg distro="rocky-8.10"'

        latest=$(latest_installed_kernel)
        test "$(uname -r)" = "${latest}"
        echo "Running kernel: $(uname -r)"
        echo "Active LSMs: $(cat /sys/kernel/security/lsm)"
        test -r /sys/kernel/btf/vmlinux
        cargo build --locked
        timeout 30s target/debug/hpc-ebpf-filter --test-attach

        install -m 755 target/debug/hpc-ebpf-filter /usr/local/bin/hpc-ebpf-filter
        install -m 644 tests/policy_probe.py /tmp/policy_probe.py
        install -m 644 tests/run-policy-probes.sh /tmp/run-policy-probes.sh
        bash /tmp/run-policy-probes.sh
        test ! -e /sys/fs/bpf/hpc-ebpf-filter
        echo 'PASS pinned links removed by --unpin'
        ;;
    *)
        echo "usage: $0 {update-kernel|test-filter}" >&2
        exit 2
        ;;
esac
