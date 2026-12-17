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
`HPC_EBPF_SKIP_ROUTE=1` there and skips the `RTM_NEWQDISC` assertion.

These probes cover the socket creation, socket option, and generic
`NETLINK_ROUTE` denials. Tests that require a DRM device, a task teardown
race, an AF_ALG descriptor created before the UID drop, or a full rootless
network environment should be added separately with appropriate VM
fixtures. They are not covered by this suite.
