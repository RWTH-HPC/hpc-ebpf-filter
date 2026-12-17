#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
vm_dir="$repo_root/target/el8"
port=22341
qemu_pid=
mkdir -p "$vm_dir"

ssh_guest() {
    ssh -p "$port" -i "$vm_dir/id_ed25519" \
        -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o ConnectTimeout=3 \
        -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
        probe@127.0.0.1 "$@"
}

cleanup() {
    result=$?
    trap - EXIT
    if [[ -n "$qemu_pid" ]] && kill -0 "$qemu_pid" 2>/dev/null; then
        timeout 8s ssh -p "$port" -i "$vm_dir/id_ed25519" \
            -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
            -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o LogLevel=ERROR -o ConnectTimeout=3 \
            probe@127.0.0.1 sudo systemctl poweroff >/dev/null 2>&1 || true
        for ((i = 0; i < 20; i++)); do
            kill -0 "$qemu_pid" 2>/dev/null || break
            sleep 1
        done
        if kill -0 "$qemu_pid" 2>/dev/null; then
            kill -TERM "$qemu_pid" 2>/dev/null || true
            sleep 2
        fi
        if kill -0 "$qemu_pid" 2>/dev/null; then
            kill -KILL "$qemu_pid" 2>/dev/null || true
        fi
    fi
    if [[ -n "$qemu_pid" ]]; then
        wait "$qemu_pid" 2>/dev/null || true
    fi
    rm -f "$vm_dir/id_ed25519" "$vm_dir/id_ed25519.pub" \
        "$vm_dir/user-data" "$vm_dir/meta-data" "$vm_dir/seed.iso" \
        "$vm_dir/source.tar.gz" "$vm_dir/OVMF_VARS.fd"
    if (( result != 0 )); then
        echo "EL8 VM test failed; last serial output:" >&2
        tail -n 100 "$vm_dir/serial.log" >&2 || true
    fi
    rm -f "$vm_dir/overlay.qcow2" "$vm_dir/base.qcow2"
    exit "$result"
}
trap cleanup EXIT

for tool in curl sha256sum qemu-img qemu-system-x86_64 genisoimage ssh-keygen ssh scp; do
    command -v "$tool" >/dev/null
done
test -e /dev/kvm

ovmf_code=
ovmf_vars=
for ovmf_dir in /usr/share/OVMF /usr/share/edk2/ovmf; do
    for suffix in _4M ""; do
        if [[ -f "$ovmf_dir/OVMF_CODE$suffix.fd" &&
              -f "$ovmf_dir/OVMF_VARS$suffix.fd" ]]; then
            ovmf_code="$ovmf_dir/OVMF_CODE$suffix.fd"
            ovmf_vars="$ovmf_dir/OVMF_VARS$suffix.fd"
            break 2
        fi
    done
done
test -n "$ovmf_code"

image_url=https://download.rockylinux.org/pub/rocky/8.10/images/x86_64/Rocky-8-GenericCloud-Base-8.10-20240528.0.x86_64.qcow2
image_sha256=e56066c58606191e96184de9a9183a3af33c59bcbd8740d8b10ca054a7a89c14
if [[ ! -f "$vm_dir/base.qcow2" ]]; then
    curl -fsSL --retry 3 --connect-timeout 20 --max-time 1500 \
        "$image_url" -o "$vm_dir/base.qcow2"
fi
printf '%s  %s\n' "$image_sha256" "$vm_dir/base.qcow2" | sha256sum --check -

if [[ ! -w /dev/kvm ]]; then
    sudo chmod a+rw /dev/kvm
fi
test -r /dev/kvm && test -w /dev/kvm

cp "$ovmf_vars" "$vm_dir/OVMF_VARS.fd"

ssh-keygen -q -t ed25519 -N '' -f "$vm_dir/id_ed25519"
public_key=$(cat "$vm_dir/id_ed25519.pub")
cat > "$vm_dir/user-data" <<EOF
#cloud-config
users:
  - default
  - name: probe
    groups: wheel
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $public_key
ssh_pwauth: false
disable_root: true
EOF
cat > "$vm_dir/meta-data" <<EOF
instance-id: rocky810-experimental-ci
local-hostname: rocky810-ci
EOF
genisoimage -quiet -output "$vm_dir/seed.iso" -volid cidata \
    -joliet -rock -graft-points \
    user-data="$vm_dir/user-data" meta-data="$vm_dir/meta-data"
qemu-img create -f qcow2 -F qcow2 -b "$vm_dir/base.qcow2" "$vm_dir/overlay.qcow2"
qemu-img resize "$vm_dir/overlay.qcow2" +8G

qemu-system-x86_64 \
    -machine q35,accel=kvm -cpu host -smp 2 -m 2048 \
    -drive "if=pflash,format=raw,readonly=on,file=$ovmf_code" \
    -drive "if=pflash,format=raw,file=$vm_dir/OVMF_VARS.fd" \
    -drive "file=$vm_dir/overlay.qcow2,if=virtio,format=qcow2" \
    -drive "file=$vm_dir/seed.iso,media=cdrom,if=ide,format=raw" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22" \
    -device virtio-net-pci,netdev=net0 \
    -serial "file:$vm_dir/serial.log" -monitor none -display none \
    >>"$vm_dir/qemu.log" 2>&1 &
qemu_pid=$!

ready=0
for ((i = 0; i < 120; i++)); do
    if ssh_guest true 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$qemu_pid" 2>/dev/null; then
        break
    fi
    sleep 2
done
test "$ready" -eq 1
ssh_guest 'timeout 300s cloud-init status --wait'

tar -C "$repo_root" --exclude=.git --exclude=target -czf "$vm_dir/source.tar.gz" .
scp -q -P "$port" -i "$vm_dir/id_ed25519" \
    -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    "$vm_dir/source.tar.gz" probe@127.0.0.1:/tmp/source.tar.gz
ssh_guest 'mkdir -p /home/probe/hpc-ebpf-filter && tar -xzf /tmp/source.tar.gz -C /home/probe/hpc-ebpf-filter'

ssh_guest 'sudo bash /home/probe/hpc-ebpf-filter/tests/el8-guest-test.sh update-kernel' \
    2>&1 | tee "$vm_dir/kernel-update.log"
expected_kernel=$(ssh_guest 'sudo grubby --default-kernel' | sed -n 's@^/boot/vmlinuz-@@p')
test -n "$expected_kernel"
ssh_guest sudo systemctl reboot >/dev/null 2>&1 || true

ready=0
for ((i = 0; i < 120; i++)); do
    if running_kernel=$(ssh_guest uname -r 2>/dev/null); then
        if [[ "$running_kernel" == "$expected_kernel" ]]; then
            ready=1
            break
        fi
    fi
    if ! kill -0 "$qemu_pid" 2>/dev/null; then
        break
    fi
    sleep 2
done
test "$ready" -eq 1
echo "Rocky 8.10 running updated kernel: $expected_kernel"

ssh_guest 'sudo bash /home/probe/hpc-ebpf-filter/tests/el8-guest-test.sh test-filter' \
    2>&1 | tee "$vm_dir/filter-test.log"
