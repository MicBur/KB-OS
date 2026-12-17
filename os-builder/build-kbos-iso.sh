#!/usr/bin/env bash
set -euo pipefail

# Builds a bootable, installable KB Shield Linux 1.0 UEFI/BIOS ISO image.
# Usage:
#   sudo ./build-kbos-iso.sh [--distro-kernel | --compile-kernel] [--ssh-pubkey /path/to/id_ed25519.pub]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORK_DIR="${KB_ISO_WORK:-/var/tmp/kb-iso-build}"
CHROOT="${WORK_DIR}/chroot"
ISO_DIR="${WORK_DIR}/iso"
DIST_DIR="${SCRIPT_DIR}/dist"
KERNEL_MODE="${KB_KERNEL_MODE:-compile}" # compile | distro
SSH_PUBKEY_FILE="${KB_SSH_PUBKEY_FILE:-}"
SUITE="${KB_UBUNTU_SUITE:-noble}"
MIRROR="${KB_UBUNTU_MIRROR:-http://archive.ubuntu.com/ubuntu}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --distro-kernel) KERNEL_MODE="distro"; shift ;;
        --compile-kernel) KERNEL_MODE="compile"; shift ;;
        --ssh-pubkey) SSH_PUBKEY_FILE="$2"; shift 2 ;;
        *) echo "Unknown option: $1"; exit 2 ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    echo "Bitte mit sudo ausführen: sudo $0 $*"
    exit 1
fi

# Auto-detect developer public SSH key if not passed explicitly
if [[ -z "${SSH_PUBKEY_FILE}" ]]; then
    for cand in \
        "/mnt/c/Users/micbu/.ssh/id_ed25519.pub" \
        "${HOME}/.ssh/id_ed25519.pub" \
        "/home/${SUDO_USER:-root}/.ssh/id_ed25519.pub"; do
        if [[ -f "${cand}" ]]; then
            SSH_PUBKEY_FILE="${cand}"
            break
        fi
    done
fi

echo "============================================================"
echo "  KB Shield Linux 1.0 ISO Builder"
echo "  Kernel-Modus : ${KERNEL_MODE}"
echo "  SSH PubKey   : ${SSH_PUBKEY_FILE:-NONE}"
echo "  Output       : ${DIST_DIR}/kbos-x86_64.iso"
echo "============================================================"

# Ensure required host tools exist
for bin in debootstrap mksquashfs xorriso grub-mkrescue mcopy curl; do
    if ! command -v "${bin}" >/dev/null 2>&1; then
        echo "[ISO] Missing host tool '${bin}'. Installing build dependencies..."
        apt-get -o DPkg::Lock::Timeout=1800 update
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=1800 install -y \
            debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin \
            grub-common dosfstools mtools curl build-essential bc bison flex \
            libelf-dev libssl-dev dwarves clang llvm libbpf-dev
        break
    fi
done

mkdir -p "${WORK_DIR}" "${DIST_DIR}"

# Step 1: Prepare or compile custom hardened Linux kernel (-kb-hardened)
KERNEL_OUT="${WORK_DIR}/kernel-out"
if [[ "${KERNEL_MODE}" == "compile" ]]; then
    if [[ ! -f "${KERNEL_OUT}/KERNEL_RELEASE" ]] || [[ ! -x "${KERNEL_OUT}/bpftool" ]] || ! grep -q '^CONFIG_FRAMEBUFFER_CONSOLE=y$' "${KERNEL_OUT}"/config-* 2>/dev/null; then
        bash "${SCRIPT_DIR}/kernel/build-custom-kernel.sh" "${KERNEL_OUT}"
    else
        EXPECTED_KREL="$(cat "${KERNEL_OUT}/KERNEL_RELEASE")"
        echo "[ISO] Reusing compiled custom kernel (${EXPECTED_KREL}) from ${KERNEL_OUT}"
    fi
fi

# Step 2: Bootstrap minimal Ubuntu rootfs (reuse cache if present)
if [[ ! -f "${CHROOT}/etc/debian_version" ]]; then
    rm -rf "${CHROOT}"
    mkdir -p "${CHROOT}"
    debootstrap --arch=amd64 --variant=minbase \
        --components=main,universe \
        "${SUITE}" "${CHROOT}" "${MIRROR}"
fi

# Clean mount teardown helper
cleanup_mounts() {
    for mp in "${CHROOT}/dev/pts" "${CHROOT}/dev" "${CHROOT}/proc" "${CHROOT}/sys"; do
        mountpoint -q "${mp}" && umount -lf "${mp}" || true
    done
}
trap cleanup_mounts EXIT

mount --bind /dev "${CHROOT}/dev"
mount --bind /dev/pts "${CHROOT}/dev/pts"
mount -t proc proc "${CHROOT}/proc"
mount -t sysfs sysfs "${CHROOT}/sys"

rm -f "${CHROOT}/etc/resolv.conf"
cp -L /etc/resolv.conf "${CHROOT}/etc/resolv.conf"

cat > "${CHROOT}/etc/apt/sources.list" <<EOF
deb ${MIRROR} ${SUITE} main universe
deb ${MIRROR} ${SUITE}-updates main universe
deb http://security.ubuntu.com/ubuntu ${SUITE}-security main universe
EOF

echo "[ISO] Installing minimal hardened OS packages into chroot..."
chroot "${CHROOT}" apt-get update
DEBIAN_FRONTEND=noninteractive chroot "${CHROOT}" apt-get install -y --no-install-recommends \
    systemd systemd-sysv systemd-resolved udev dbus kmod \
    live-boot initramfs-tools \
    openssh-server nftables iproute2 iputils-ping ca-certificates curl openssl \
    python3 python3-venv python3-pip \
    apparmor apparmor-utils unattended-upgrades \
    clang llvm make libbpf-dev linux-libc-dev \
    rsync parted dosfstools gdisk grub-pc-bin grub-efi-amd64-bin grub2-common \
    sudo less nano kbd

if [[ "${KERNEL_MODE}" == "distro" ]]; then
    DEBIAN_FRONTEND=noninteractive chroot "${CHROOT}" apt-get install -y --no-install-recommends \
        linux-image-generic
else
    KREL="$(cat "${KERNEL_OUT}/KERNEL_RELEASE")"
    echo "[ISO] Injecting custom hardened kernel ${KREL}..."
    rm -rf "${CHROOT}"/boot/vmlinuz-* "${CHROOT}"/boot/initrd.img-* "${CHROOT}"/boot/config-* "${CHROOT}"/lib/modules/*
    mkdir -p "${CHROOT}/boot" "${CHROOT}/lib/modules"
    cp -f "${KERNEL_OUT}/vmlinuz-${KREL}" "${CHROOT}/boot/vmlinuz-${KREL}"
    cp -f "${KERNEL_OUT}/config-${KREL}" "${CHROOT}/boot/config-${KREL}"
    cp -a "${KERNEL_OUT}/lib/modules/${KREL}" "${CHROOT}/lib/modules/${KREL}"
    if [[ -x "${KERNEL_OUT}/bpftool" ]]; then
        cp -f "${KERNEL_OUT}/bpftool" "${CHROOT}/usr/local/sbin/bpftool"
        chmod 755 "${CHROOT}/usr/local/sbin/bpftool"
    fi
    chroot "${CHROOT}" depmod -a "${KREL}"
    chroot "${CHROOT}" update-initramfs -c -k "${KREL}"
fi

echo "[ISO] Copying KB Shield software stack into /opt/kbshield..."
rm -rf "${CHROOT}/opt/kbshield"
mkdir -p "${CHROOT}/opt/kbshield/data"
cp -r --no-preserve=mode,ownership "${REPO_ROOT}/pyproject.toml" "${REPO_ROOT}/requirements.txt" "${CHROOT}/opt/kbshield/"
cp -r --no-preserve=mode,ownership "${REPO_ROOT}/backend" "${REPO_ROOT}/kernel" "${REPO_ROOT}/agents" \
      "${REPO_ROOT}/tui" "${REPO_ROOT}/simulator" "${CHROOT}/opt/kbshield/"
if [[ -d "${REPO_ROOT}/frontend/dist" ]]; then
    mkdir -p "${CHROOT}/opt/kbshield/frontend"
    cp -r --no-preserve=mode,ownership "${REPO_ROOT}/frontend/dist" "${CHROOT}/opt/kbshield/frontend/dist"
fi

echo "[ISO] Creating Python virtual environment and compiling eBPF/XDP filter..."
chroot "${CHROOT}" python3 -m venv /opt/kbshield/venv
chroot "${CHROOT}" /opt/kbshield/venv/bin/pip install --no-cache-dir --upgrade pip
chroot "${CHROOT}" /opt/kbshield/venv/bin/pip install --no-cache-dir \
    "fastapi>=0.115.0" "uvicorn[standard]>=0.32.0" "pydantic>=2.10.0" \
    "httpx>=0.28.0" "google-genai>=3.8.0" "rich>=13.9.0" "psutil>=6.1.0" "pyyaml>=6.0.2"

for sp in "${CHROOT}"/opt/kbshield/venv/lib/python*/site-packages; do
    printf "/opt/kbshield/backend\n/opt/kbshield\n" > "${sp}/kbshield.pth"
done

chroot "${CHROOT}" make -C /opt/kbshield/kernel/xdp || true
ln -sf /opt/kbshield/kernel/xdp/kb_xdp_ctl.py "${CHROOT}/usr/local/sbin/kb-xdp-ctl"

echo "[ISO] Applying KB Shield hardened rootfs overlay (clean permissions)..."
cp -r --no-preserve=mode,ownership "${SCRIPT_DIR}/rootfs/." "${CHROOT}/"
chmod 644 \
    "${CHROOT}/etc/os-release" \
    "${CHROOT}/etc/issue" \
    "${CHROOT}/etc/sysctl.d/99-kb-hardening.conf" \
    "${CHROOT}/etc/ssh/sshd_config.d/99-kb-hardening.conf" \
    "${CHROOT}/etc/systemd/network/20-wired.network" \
    "${CHROOT}/etc/systemd/system/kb-"*.service \
    "${CHROOT}/etc/systemd/system/systemd-networkd-wait-online.service.d/timeout.conf"
chmod 640 "${CHROOT}/etc/nftables.conf"
sed -i 's/\r$//' \
    "${CHROOT}/etc/nftables.conf" \
    "${CHROOT}/usr/local/sbin/kb-firstboot" \
    "${CHROOT}/usr/local/sbin/kb-ssh-gate" \
    "${CHROOT}/usr/local/sbin/kb-admin-ip" \
    "${CHROOT}/usr/local/sbin/kb-install" \
    "${CHROOT}/opt/kbshield/kernel/xdp/kb_xdp_ctl.py" || true
chmod 755 \
    "${CHROOT}/usr/local/sbin/kb-firstboot" \
    "${CHROOT}/usr/local/sbin/kb-ssh-gate" \
    "${CHROOT}/usr/local/sbin/kb-admin-ip" \
    "${CHROOT}/usr/local/sbin/kb-install" \
    "${CHROOT}/opt/kbshield/kernel/xdp/kb_xdp_ctl.py"

echo "kbshield" > "${CHROOT}/etc/hostname"
cat > "${CHROOT}/etc/hosts" <<EOF
127.0.0.1 localhost
127.0.1.1 kbshield
::1       localhost ip6-localhost ip6-loopback
EOF

# Configure admin user 'kb' (key-only SSH + sudo)
if ! chroot "${CHROOT}" id kb >/dev/null 2>&1; then
    chroot "${CHROOT}" useradd -m -s /bin/bash -G sudo kb
fi
echo "kb ALL=(ALL) NOPASSWD:ALL" > "${CHROOT}/etc/sudoers.d/kb"
chmod 440 "${CHROOT}/etc/sudoers.d/kb"

# Embed SSH public key for remote development & maintenance
if [[ -n "${SSH_PUBKEY_FILE}" && -f "${SSH_PUBKEY_FILE}" ]]; then
    for uhome in "${CHROOT}/root" "${CHROOT}/home/kb"; do
        mkdir -p "${uhome}/.ssh"
        cp -f "${SSH_PUBKEY_FILE}" "${uhome}/.ssh/authorized_keys"
        chmod 700 "${uhome}/.ssh"
        chmod 600 "${uhome}/.ssh/authorized_keys"
    done
    chroot "${CHROOT}" chown -R kb:kb /home/kb/.ssh
fi

# Ensure systemd-resolved stub symlink for DNS on target boot
rm -f "${CHROOT}/etc/resolv.conf"
ln -sf /run/systemd/resolve/stub-resolv.conf "${CHROOT}/etc/resolv.conf"

# Enable services cleanly
chroot "${CHROOT}" systemctl enable \
    systemd-networkd systemd-resolved nftables ssh apparmor \
    unattended-upgrades kb-firstboot kb-core kb-tarpit \
    kb-agent kb-tui || true

# Clean apt caches and generate ISO-27001 SBOM before SquashFS packing
mkdir -p "${CHROOT}/opt/kbshield/sbom"
chroot "${CHROOT}" dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' > "${CHROOT}/opt/kbshield/sbom/sbom-dpkg.tsv"
chroot "${CHROOT}" /opt/kbshield/venv/bin/pip list --format=json > "${CHROOT}/opt/kbshield/sbom/sbom-python.json"
cp -f "${CHROOT}/opt/kbshield/sbom/sbom-dpkg.tsv" "${DIST_DIR}/sbom-dpkg.tsv"
cp -f "${CHROOT}/opt/kbshield/sbom/sbom-python.json" "${DIST_DIR}/sbom-python.json"

chroot "${CHROOT}" apt-get clean
rm -rf "${CHROOT}/var/lib/apt/lists/"* "${CHROOT}/tmp/"*

cleanup_mounts
trap - EXIT

echo "[ISO] Packing compressed SquashFS rootfs..."
rm -rf "${ISO_DIR}"
mkdir -p "${ISO_DIR}/live" "${ISO_DIR}/boot/grub"

mksquashfs "${CHROOT}" "${ISO_DIR}/live/filesystem.squashfs" \
    -comp zstd -Xcompression-level 12 -noappend \
    -e boot/grub

# Copy kernel and initrd into ISO live dir
VMLINUZ_PATH="$(ls -1 "${CHROOT}"/boot/vmlinuz-* | sort -V | tail -n 1)"
INITRD_PATH="$(ls -1 "${CHROOT}"/boot/initrd.img-* | sort -V | tail -n 1)"
cp -f "${VMLINUZ_PATH}" "${ISO_DIR}/live/vmlinuz"
cp -f "${INITRD_PATH}" "${ISO_DIR}/live/initrd.img"

mkdir -p "${ISO_DIR}/boot/grub/i386-pc" "${ISO_DIR}/boot/grub/x86_64-efi" "${ISO_DIR}/EFI/BOOT"
cp -a /usr/lib/grub/i386-pc/*.mod /usr/lib/grub/i386-pc/*.lst "${ISO_DIR}/boot/grub/i386-pc/" 2>/dev/null || true
cp -a /usr/lib/grub/x86_64-efi/*.mod /usr/lib/grub/x86_64-efi/*.lst "${ISO_DIR}/boot/grub/x86_64-efi/" 2>/dev/null || true

cat > "${ISO_DIR}/boot/grub/grub.cfg" <<'EOF'
set timeout=3
set default=0

search --no-floppy --set=root --file /live/vmlinuz

menuentry "KB Shield Linux 1.0 (Hardened Live & SSD Installer)" {
    linux /live/vmlinuz boot=live earlycon=efifb nowatchdog nmi_watchdog=0 console=ttyS0,115200 console=tty0 apparmor=1 security=apparmor
    initrd /live/initrd.img
}

menuentry "KB Shield Linux 1.0 (Old ASUS / Laptop Safe Boot: nomodeset + no-IOMMU)" {
    linux /live/vmlinuz boot=live earlycon=efifb nomodeset nowatchdog nmi_watchdog=0 intremap=off intel_iommu=off efi=noruntime console=ttyS0,115200 console=tty0 apparmor=1 security=apparmor
    initrd /live/initrd.img
}

menuentry "KB Shield Linux 1.0 (Verbose Debug Console)" {
    linux /live/vmlinuz boot=live systemd.log_level=info console=ttyS0,115200 console=tty0 apparmor=1 security=apparmor
    initrd /live/initrd.img
}
EOF

EARLY_CFG="${WORK_DIR}/grub-early.cfg"
cat > "${EARLY_CFG}" <<'EOF'
search --no-floppy --set=root --file /live/vmlinuz
set prefix=($root)/boot/grub
configfile ($root)/boot/grub/grub.cfg
EOF

echo "[ISO] Building Universal BIOS (MBR 0x80) + UEFI (FAT32 ESP) bootloader images..."
grub-mkimage -O i386-pc -o "${WORK_DIR}/core.img" -p /boot/grub -c "${EARLY_CFG}" \
    biosdisk part_msdos part_gpt iso9660 fat ext2 normal boot linux search search_fs_file configfile ls echo all_video serial terminal
cat /usr/lib/grub/i386-pc/cdboot.img "${WORK_DIR}/core.img" > "${ISO_DIR}/boot/grub/bios_cd.img"

grub-mkimage -O x86_64-efi -o "${ISO_DIR}/EFI/BOOT/BOOTX64.EFI" -p /boot/grub -c "${EARLY_CFG}" \
    part_msdos part_gpt iso9660 fat ext2 normal boot linux search search_fs_file configfile ls echo all_video efi_gop serial terminal

dd if=/dev/zero of="${ISO_DIR}/boot/grub/efi.img" bs=1M count=34 status=none
mkfs.vfat -F32 -n KB-ESP "${ISO_DIR}/boot/grub/efi.img" >/dev/null
mmd -i "${ISO_DIR}/boot/grub/efi.img" ::/EFI ::/EFI/BOOT
mcopy -i "${ISO_DIR}/boot/grub/efi.img" "${ISO_DIR}/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI

echo "[ISO] Generating Universal MBR (0x80 Active) + UEFI FAT32 hybrid ISO..."
xorriso -as mkisofs \
    -o "${DIST_DIR}/kbos-x86_64.iso" \
    -V "KBSHIELD_1_0" \
    -J -R -joliet-long \
    --grub2-mbr /usr/lib/grub/i386-pc/boot_hybrid.img \
    --grub2-boot-info \
    --mbr-force-bootable \
    -partition_offset 16 \
    -iso_mbr_part_type 0x83 \
    -b boot/grub/bios_cd.img \
    -no-emul-boot \
    -boot-load-size 4 \
    -boot-info-table \
    -eltorito-alt-boot \
    -e boot/grub/efi.img \
    -no-emul-boot \
    -append_partition 2 0xef "${ISO_DIR}/boot/grub/efi.img" \
    "${ISO_DIR}"

echo "============================================================"
echo "  SUCCESS! Universal MBR + UEFI Bootable ISO ready:"
echo "  ${DIST_DIR}/kbos-x86_64.iso"
echo "  Size: $(du -h "${DIST_DIR}/kbos-x86_64.iso" | cut -f1)"
echo "============================================================"
