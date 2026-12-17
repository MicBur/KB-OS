#!/usr/bin/env bash
set -euo pipefail

# Compiles a custom hardened Linux LTS kernel (x86_64) using KB Shield's security config fragment.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="${KB_KERNEL_WORK:-/var/tmp/kb-kernel-build}"
OUT_DIR="${1:-${SCRIPT_DIR}/out}"
KERNEL_VERSION="${KB_KERNEL_VERSION:-6.12.122}"
KERNEL_MAJOR="${KERNEL_VERSION%%.*}"
TARBALL="linux-${KERNEL_VERSION}.tar.xz"
URL="https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_MAJOR}.x/${TARBALL}"

mkdir -p "${WORK_DIR}" "${OUT_DIR}"
cd "${WORK_DIR}"

if [[ ! -f "${TARBALL}" ]]; then
    echo "[KBKernel] Downloading Linux ${KERNEL_VERSION} source..."
    curl -fsSL -o "${TARBALL}" "${URL}"
fi

SRC_DIR="${WORK_DIR}/linux-${KERNEL_VERSION}"
if [[ ! -d "${SRC_DIR}" ]]; then
    echo "[KBKernel] Extracting ${TARBALL}..."
    tar -xf "${TARBALL}"
fi

cd "${SRC_DIR}"
echo "[KBKernel] Generating base x86_64 defconfig + hardened fragment..."
make x86_64_defconfig
./scripts/kconfig/merge_config.sh -m .config "${SCRIPT_DIR}/kb-hardened.config"
./scripts/config --disable WERROR || true
make olddefconfig

CORES="$(nproc)"
echo "[KBKernel] Building bzImage & modules on ${CORES} CPU cores..."
make -j"${CORES}" CC="gcc -std=gnu11" KCFLAGS="-Wno-unterminated-string-initialization" bzImage modules

KREL="$(make -s kernelrelease)"
echo "[KBKernel] Installing kernel (${KREL}) and modules to ${OUT_DIR}..."
rm -rf "${OUT_DIR}/lib/modules"
make INSTALL_MOD_PATH="${OUT_DIR}" modules_install
cp -f arch/x86/boot/bzImage "${OUT_DIR}/vmlinuz-${KREL}"
cp -f .config "${OUT_DIR}/config-${KREL}"
make -C tools/bpf/bpftool clean >/dev/null 2>&1 || true
make -C tools/bpf/bpftool -j"${CORES}" \
    CC="gcc -std=gnu11" \
    VMLINUX_BTF="" \
    feature-libcap=0 \
    feature-llvm=0 \
    feature-libbfd=0 \
    EXTRA_LDFLAGS="-static" \
    LIBS="libbpf/libbpf.a -lelf -lz -lzstd"
cp -f tools/bpf/bpftool/bpftool "${OUT_DIR}/bpftool"
strip --strip-unneeded "${OUT_DIR}/bpftool" 2>/dev/null || true
chmod 755 "${OUT_DIR}/bpftool"
echo "${KREL}" > "${OUT_DIR}/KERNEL_RELEASE"
echo "[KBKernel] Done: ${OUT_DIR}/vmlinuz-${KREL}"
