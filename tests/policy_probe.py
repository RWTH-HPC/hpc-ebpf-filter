#!/usr/bin/env python3
"""Harmless system-call probes for an already attached hpc-ebpf-filter.

Run as an ordinary host UID in an isolated VM. Invalid option payloads ensure
that a missing filter cannot accidentally configure a real kernel feature.
"""

import errno
import os
import socket
import struct
import sys


def expect_denied(label, expected_errno, operation):
    try:
        operation()
    except OSError as error:
        if error.errno != expected_errno:
            raise AssertionError(
                f"{label}: expected errno {expected_errno}, got {error.errno}"
            ) from error
    else:
        raise AssertionError(f"{label}: operation was unexpectedly allowed")
    print(f"PASS {label}: errno {expected_errno}")


def expect_allowed(label, operation):
    try:
        operation()
    except OSError as error:
        raise AssertionError(f"{label}: unexpected errno {error.errno}") from error
    print(f"PASS {label}: allowed")


def create_socket(family, sock_type, protocol=0):
    with socket.socket(family, sock_type, protocol):
        pass


def set_socket_option(family, sock_type, level, option, value):
    with socket.socket(family, sock_type) as sock:
        sock.setsockopt(level, option, value)


def send_forbidden_route_message():
    # RTM_NEWQDISC (36) is denied by message type before the kernel parses the
    # deliberately incomplete netlink payload. No qdisc can be created.
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as sock:
        header = struct.pack("=IHHII", 16, 36, 1, 1, 0)
        sock.sendto(header, (0, 0))


def main():
    if os.getuid() < 1000:
        raise RuntimeError("policy probes must run as an unprivileged host UID >= 1000")

    # Positive controls detect a policy that accidentally denies all sockets.
    expect_allowed("AF_UNIX socket", lambda: create_socket(socket.AF_UNIX, socket.SOCK_STREAM))
    expect_allowed("AF_INET socket", lambda: create_socket(socket.AF_INET, socket.SOCK_STREAM))
    expect_allowed("NETLINK_ROUTE socket", lambda: create_socket(socket.AF_NETLINK, socket.SOCK_RAW, 0))
    expect_allowed(
        "SO_REUSEPORT",
        lambda: set_socket_option(socket.AF_INET, socket.SOCK_DGRAM, socket.SOL_SOCKET, socket.SO_REUSEPORT, 1),
    )

    expect_denied("AF_PACKET socket", errno.EACCES, lambda: create_socket(socket.AF_PACKET, socket.SOCK_RAW))
    expect_denied("AF_INET/SOCK_PACKET", errno.EACCES, lambda: create_socket(socket.AF_INET, 10))
    expect_denied("AF_ALG socket", errno.EACCES, lambda: create_socket(38, socket.SOCK_SEQPACKET))
    expect_denied("NETLINK_NFLOG socket", errno.EACCES, lambda: create_socket(socket.AF_NETLINK, socket.SOCK_RAW, 5))
    expect_denied("NETLINK_XFRM socket", errno.EACCES, lambda: create_socket(socket.AF_NETLINK, socket.SOCK_RAW, 6))
    expect_denied("NETLINK_NETFILTER socket", errno.EACCES, lambda: create_socket(socket.AF_NETLINK, socket.SOCK_RAW, 12))

    # Invalid payloads make these probes harmless if the filter is absent.
    # With the filter attached, the LSM hook rejects before option parsing.
    expect_denied("IPT_SO_SET_REPLACE", errno.EPERM, lambda: set_socket_option(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_IP, 64, b""))
    expect_denied("IPT_SO_SET_ADD_COUNTERS", errno.EPERM, lambda: set_socket_option(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_IP, 65, b""))
    expect_denied("IPV6_ADDRFORM", errno.EPERM, lambda: set_socket_option(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_IPV6, 1, b""))
    expect_denied("TCP_ULP", errno.EPERM, lambda: set_socket_option(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, 31, b""))
    expect_denied("SO_ATTACH_REUSEPORT_CBPF", errno.EPERM, lambda: set_socket_option(socket.AF_INET, socket.SOCK_DGRAM, socket.SOL_SOCKET, 51, b""))
    if os.environ.get("HPC_EBPF_SKIP_ROUTE") == "1":
        print("SKIP RTM_NEWQDISC: NETLINK_ROUTE filtering disabled for this build")
    else:
        expect_denied("RTM_NEWQDISC", errno.EACCES, send_forbidden_route_message)


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, OSError, RuntimeError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        sys.exit(1)
