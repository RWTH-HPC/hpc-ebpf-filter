# Policy regression probes

`policy_probe.py` checks the filter's observable decisions using harmless
system calls. It does not contain kernel crash or privilege-escalation
reproducers. Denied socket options use empty payloads, and the denied netlink
request has no operation body.

The CI job boots a disposable distro VM, starts the filter, and runs the
probes as host UID 65534 through `run-policy-probes.sh`. Positive controls
check that ordinary socket creation and `SO_REUSEPORT` remain usable. A
denial test requires the filter's exact errno, so a kernel rejection for a
different reason does not count as a pass.

On EL8, `NETLINK_ROUTE` filtering is omitted by the build. The runner sets
`HPC_EBPF_SKIP_ROUTE=1` there and skips the `RTM_NEWQDISC` assertion. It
expects six pinned links on EL8 and eight on the other CI distributions.

The separate Rocky 8.10 cloud VM workflow runs weekly, on manual dispatch,
and on changes to its test harness. It does not run on every source change;
dispatch it before merging an EL8-specific change. The VM downloads the
official 8.10 cloud image, installs an updated 8.10 kernel from Rocky's
repositories, then builds against that running kernel's BTF. The job reports
the actual kernel version; Rocky mirrors may serve different update levels.

These probes cover the socket creation, socket option, and generic
`NETLINK_ROUTE` denials. Tests that require a DRM device, a task teardown
race, an AF_ALG descriptor created before the UID drop, or a full rootless
network environment should be added separately with appropriate VM
fixtures. They are not covered by this suite.
