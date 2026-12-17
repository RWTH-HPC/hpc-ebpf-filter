#!/usr/bin/env bash
set -euo pipefail

if [[ -e /sys/fs/bpf/hpc-ebpf-filter ]]; then
    echo 'refusing to replace an existing filter; use a fresh test VM' >&2
    exit 1
fi

filter_pid=
cleanup() {
    if [[ -n "${filter_pid}" ]]; then
        kill "${filter_pid}" 2>/dev/null || true
        wait "${filter_pid}" 2>/dev/null || true
    fi
    /usr/local/bin/hpc-ebpf-filter --unpin
}
trap cleanup EXIT

/usr/local/bin/hpc-ebpf-filter >/tmp/hpc-ebpf-filter-policy.log 2>&1 &
filter_pid=$!

ready=0
for _ in {1..50}; do
    if [[ -e /sys/fs/bpf/hpc-ebpf-filter/deny_socket_create &&
          -e /sys/fs/bpf/hpc-ebpf-filter/deny_setsockopt &&
          -e /sys/fs/bpf/hpc-ebpf-filter/deny_netlink_send ]]; then
        ready=1
        break
    fi
    if ! kill -0 "${filter_pid}" 2>/dev/null; then
        cat /tmp/hpc-ebpf-filter-policy.log
        exit 1
    fi
    sleep 0.1
done

if [[ ${ready} -ne 1 ]]; then
    cat /tmp/hpc-ebpf-filter-policy.log
    echo 'filter did not pin its links' >&2
    exit 1
fi

expected_links=8
if [[ -r /etc/os-release ]]; then
    # EL8 builds intentionally omit the NETLINK_ROUTE policy.
    . /etc/os-release
    case "${ID:-}:${VERSION_ID:-}" in
        rocky:8.*|almalinux:8.*)
            export HPC_EBPF_SKIP_ROUTE=1
            expected_links=6
            ;;
    esac
fi

actual_links=$(find /sys/fs/bpf/hpc-ebpf-filter -maxdepth 1 -type f | wc -l)
if [[ ${actual_links} -ne ${expected_links} ]]; then
    echo "expected ${expected_links} pinned links, found ${actual_links}" >&2
    exit 1
fi
echo "PASS pinned BPF LSM links: ${actual_links}"

setpriv --reuid 65534 --regid 65534 --clear-groups \
    python3 /tmp/policy_probe.py
