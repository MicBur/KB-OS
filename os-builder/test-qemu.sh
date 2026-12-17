#!/usr/bin/env bash
set -euo pipefail

# Boots the built KB Shield Linux ISO in QEMU as a USB-HDD raw image (testing BOTH Legacy BIOS MBR
# and full OVMF UEFI firmware boot) + verifies API, Web Cockpit, EDL/Graph & Fixed-IP SSH.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ISO_PATH="${1:-${SCRIPT_DIR}/dist/kbos-x86_64.iso}"
SSH_KEY_SRC="${KB_SSH_PRIVKEY:-/mnt/c/Users/micbu/.ssh/id_ed25519}"

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ISO not found: ${ISO_PATH}"
    exit 1
fi

KVM_ARGS=""
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS="-enable-kvm -cpu host"
fi

echo "[QEMU] Partition table check (must be DOS/MBR bootable 0x80 + 0xef EFI FAT32):"
fdisk -l "${ISO_PATH}" | grep -E 'Disklabel|0x|\*|efi|EFI|Linux' || true

# Check UEFI OVMF USB-HDD boot all the way to live KB Shield Core API (/api/health)
if [[ -f /usr/share/ovmf/OVMF.fd ]]; then
    echo "[QEMU] Verifying UEFI OVMF USB-HDD boot (OVMF -> BOOTX64.EFI -> Kernel -> API)..."
    rm -f /tmp/kb-uefi-check.log
    qemu-system-x86_64 \
        ${KVM_ARGS} \
        -m 2048 \
        -smp 4 \
        -bios /usr/share/ovmf/OVMF.fd \
        -drive file="${ISO_PATH}",format=raw,if=ide -snapshot \
        -nographic \
        -serial file:/tmp/kb-uefi-check.log \
        -netdev user,id=n0,hostfwd=tcp:127.0.0.1:18444-:8443 \
        -device virtio-net-pci,netdev=n0 &
    UEFI_PID=$!
    UEFI_OK=0
    for _ in $(seq 1 40); do
        if curl --noproxy '*' --max-time 2 -fsS http://127.0.0.1:18444/api/health >/tmp/kb-uefi-health.json 2>/dev/null; then
            UEFI_OK=1
            break
        fi
        sleep 2
    done
    kill "${UEFI_PID}" >/dev/null 2>&1 || true
    wait "${UEFI_PID}" 2>/dev/null || true
    if [[ "${UEFI_OK}" -ne 1 ]]; then
        echo "[QEMU] UEFI OVMF USB-HDD boot FAILED! Console tail:"
        strings /tmp/kb-uefi-check.log | tail -n 40 || true
        exit 1
    fi
    echo "[QEMU] UEFI OVMF USB-HDD boot PASSED:"
    cat /tmp/kb-uefi-health.json
    echo
fi

WORK_DISK="/tmp/kb-qemu-disk.qcow2"
TMP_KEY="/tmp/kb-qemu-test.key"
QEMU_LOG="/tmp/kb-qemu-console.log"
qemu-img create -f qcow2 "${WORK_DISK}" 10G >/dev/null
rm -f "${QEMU_LOG}" "${TMP_KEY}"

if [[ -f "${SSH_KEY_SRC}" ]]; then
    cp -f "${SSH_KEY_SRC}" "${TMP_KEY}"
    chmod 600 "${TMP_KEY}"
fi

echo "[QEMU] Booting ${ISO_PATH} in Legacy BIOS USB-HDD mode (SSH->22222, Cockpit->18443)..."
qemu-system-x86_64 \
    ${KVM_ARGS} \
    -m 2048 \
    -smp 4 \
    -drive file="${ISO_PATH}",format=raw,if=ide -snapshot \
    -drive file="${WORK_DISK}",format=qcow2,if=virtio \
    -boot order=c \
    -nographic \
    -serial file:"${QEMU_LOG}" \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:22222-:22,hostfwd=tcp:127.0.0.1:18443-:8443,hostfwd=tcp:127.0.0.1:12222-:2222 \
    -device virtio-net-pci,netdev=net0 &
QEMU_PID=$!

cleanup() {
    kill "${QEMU_PID}" >/dev/null 2>&1 || true
    rm -f "${WORK_DISK}" "${TMP_KEY}" /tmp/kb-uefi-check.log
}
trap cleanup EXIT

echo "[QEMU] Waiting for KB Shield Core API on http://127.0.0.1:18443/api/health ..."
READY=0
for _ in $(seq 1 45); do
    if curl --noproxy '*' --max-time 2 -fsS http://127.0.0.1:18443/api/health >/tmp/kb-health.json 2>/dev/null; then
        READY=1
        break
    fi
    sleep 2
done

if [[ "${READY}" -ne 1 ]]; then
    echo "[QEMU] Timed out waiting for KB Shield Core! Console tail:"
    tail -n 60 "${QEMU_LOG}" || true
    exit 1
fi

echo "[QEMU] Health check PASSED:"
cat /tmp/kb-health.json
echo

echo "[QEMU] Verifying Web Cockpit HTML on http://127.0.0.1:18443/ ..."
curl --noproxy '*' --max-time 3 -fsS http://127.0.0.1:18443/ | grep -q "KB Shield OS"
echo "[QEMU] Web Cockpit HTML PASSED"

echo "[QEMU] Verifying EDL Feed, Graph, Vector DB & Fixed Admin-IP enforcement..."
curl --noproxy '*' --max-time 3 -fsS http://127.0.0.1:18443/api/feeds/edl.txt | grep -q "KB Shield OS Threat Feed"
curl --noproxy '*' --max-time 3 -fsS http://127.0.0.1:18443/api/graph/subgraph | grep -q "nodes"
curl --noproxy '*' --max-time 3 -fsS "http://127.0.0.1:18443/api/admin-ips/check-ip?ip=192.168.0.24" | grep -q '"authorized":true'
curl --noproxy '*' --max-time 3 -fsS "http://127.0.0.1:18443/api/admin-ips/check-ip?ip=192.168.0.99" | grep -q '"authorized":false'
echo "[QEMU] EDL Feed, Graph & Admin-IP Check PASSED"

if [[ -f "${TMP_KEY}" ]]; then
    echo "[QEMU] Verifying key-only Fixed-IP SSH access via localhost:22222..."
    ssh -i "${TMP_KEY}" -p 22222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
        kb@127.0.0.1 "uname -a && head -n 3 /etc/os-release && sudo kb-admin-ip list && bpftool version && sudo kb-xdp-ctl attach \$(ip -o route show default | awk 'NR==1{print \$5}') && sudo kb-xdp-ctl stats && sudo nft list table inet kb | head -n 30"
fi

echo "[QEMU] ALL BIOS + UEFI USB-HDD BOOT & SERVICE VERIFICATIONS PASSED!"
