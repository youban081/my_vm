"""Single-job build of the separately verified minimal Linux fixture."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import argparse

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('--disk', action='store_true', help='separate virtio-blk analysis kernel')
    parser.add_argument('--gui', action='store_true')
    parser.add_argument('--net', action='store_true', help='separate virtio-blk + IPv4 virtio-net mock-network kernel')
    parser.add_argument('--jobs', type=int, choices=(1,2,3), default=1)
    parser.add_argument('--wow', action='store_true',help='Wine WoW64 compatibility guest')
    parser.add_argument('--wine', action='store_true')
    args = parser.parse_args()
    if args.wow:args.wine=True
    if args.wine:
        args.gui=True
    if sum((args.disk,args.net,args.gui))>1:
        raise RuntimeError("choose at most one of --disk or --net")
    provenance = json.loads((ROOT / "docs/evidence/minimal-kernel-provenance.json").read_text())
    if "[GNUPG:] VALIDSIG " not in provenance["signature_status"]:
        raise RuntimeError("verified source provenance required")
    source = Path(provenance["source_directory"])
    if args.gui:
        from patch_gui_kernel import apply
        apply(source)
    variant = 'build-wow' if args.wow else 'build-wine' if args.wine else 'build-gui' if args.gui else 'build-net' if args.net else ('build-disk' if args.disk else 'build')
    output = ROOT / ".cache/minimal-kernel" / variant
    output.mkdir(exist_ok=True)
    fragment = ROOT / "guest/minimal-linux/tiny.config"
    if args.disk or args.net or args.gui:
        merged = output / ("net.config" if args.net else "disk.config")
        parts = [fragment.read_text(), (ROOT / 'guest/analysis/disk.config').read_text()]
        if args.gui:
            parts.append("CONFIG_NET=y\nCONFIG_UNIX=y\nCONFIG_INET=n\nCONFIG_SHMEM=y\nCONFIG_TMPFS=y\nCONFIG_SYSVIPC=y\nCONFIG_MEMFD_CREATE=y\nCONFIG_SECCOMP=y\nCONFIG_SECCOMP_FILTER=y")
        if args.wine:
            parts.append((ROOT / 'guest/analysis/wine.config').read_text())
        if args.wow:
            parts.append((ROOT / 'guest/analysis/wow.config').read_text())
        if args.net:
            parts.append((ROOT / 'guest/analysis/net.config').read_text() + "\nCONFIG_SECCOMP=y\nCONFIG_SECCOMP_FILTER=y")
        merged.write_text('\n'.join(parts) + '\n')
        fragment = merged
    native = ROOT / ".tools/native/usr"
    environment = os.environ.copy()
    environment.update({"PATH": str(native / "bin") + ":/usr/bin:/bin",
                        "BISON_PKGDATADIR": str(native / "share/bison"),
                        "M4": str(native / "bin/m4"),
                        "KCONFIG_ALLCONFIG": str(fragment),
                        "KBUILD_BUILD_USER": "vm-builder", "KBUILD_BUILD_HOST": "local",
                        "KBUILD_BUILD_TIMESTAMP": "Thu Jan 1 00:00:00 UTC 1970",
                        "KBUILD_BUILD_VERSION": "1", "SOURCE_DATE_EPOCH": "0"})
    make = ["make", "-C", str(source), "O=" + str(output), "ARCH=x86_64", f"-j{args.jobs}", "LIBELF_FLAGS=-I" + str(native / "include"), "LIBELF_LIBS=-l:libelf.so.1"]
    if args.disk or args.net or args.gui:
        # Preserve x86 BCJ and single-threading while capping the build-time dictionary.
        make.append("XZ=/usr/bin/xz --memlimit-compress=96MiB")
    subprocess.run([*make, "allnoconfig"], env=environment, check=True)
    configuration = (output / ".config").read_text()
    required = ["CONFIG_64BIT=y", "CONFIG_RELOCATABLE=y", "CONFIG_BLK_DEV_INITRD=y", "CONFIG_RD_GZIP=y",
                "CONFIG_BINFMT_ELF=y", "CONFIG_BINFMT_SCRIPT=y", "CONFIG_PROC_FS=y", "CONFIG_SERIAL_8250_CONSOLE=y"]
    if args.disk or args.net or args.gui:
        required += ["CONFIG_BLOCK=y", "CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y", "CONFIG_VIRTIO_BLK=y", "CONFIG_DEVTMPFS=y"]
        required += ["CONFIG_" + name + "=y" for name in (
            "KERNEL_XZ", "RD_XZ", "XZ_DEC_X86", "EXT2_FS", "EXT2_FS_XATTR", "OVERLAY_FS", "FB_DEVICE", "FB_VIRTUAL",
            "INPUT_EVDEV", "INPUT_UINPUT", "X86_IOPL_IOPERM")]
    if args.gui:
        required += ["CONFIG_UNIX=y","CONFIG_TMPFS=y","CONFIG_SHMEM=y","# CONFIG_INET is not set","CONFIG_SECCOMP=y","CONFIG_SECCOMP_FILTER=y"]
    elif args.net:
        required += ["CONFIG_NET=y", "CONFIG_INET=y", "CONFIG_NETDEVICES=y", "CONFIG_VIRTIO_NET=y",
                     "# CONFIG_IPV6 is not set", "CONFIG_SECCOMP=y", "CONFIG_SECCOMP_FILTER=y"]
    else:
        required += ["# CONFIG_NET is not set"]
    if args.wine:
        required += ['CONFIG_PROC_PAGE_MONITOR=y','# CONFIG_NETDEVICES is not set','CONFIG_SQUASHFS_XZ=y','CONFIG_BLK_DEV_LOOP=y','CONFIG_FILE_LOCKING=y','CONFIG_EVENTFD=y']
    if args.wow:required += ['CONFIG_IA32_EMULATION=y','# CONFIG_SWAP is not set']
    for setting in required:
        if setting not in configuration:
            raise RuntimeError("kernel setting not honored: " + setting)
    subprocess.run([*make, "bzImage"], env=environment, check=True)
    kernel = output / "arch/x86/boot/bzImage"
    result = {"kernel_bytes": kernel.stat().st_size, "kernel_sha256": hashlib.file_digest(kernel.open("rb"), "sha256").hexdigest(),
              "configuration_sha256": hashlib.sha256(configuration.encode()).hexdigest(), "jobs": args.jobs,
              "kernel_path": str(kernel), "configuration_path": str(output / ".config"),
              "scope": "minimal mock-network IPv4-only fixture; no host routing or IPv6" if args.net else "minimal fixed boot fixture; no general OS compatibility claim"}
    record = "wow-kernel-build.json" if args.wow else "wine-kernel-build.json" if args.wine else "gui-kernel-build.json" if args.gui else "net-kernel-build.json" if args.net else ("disk-kernel-build.json" if args.disk else "minimal-kernel-build.json")
    (ROOT / "docs/evidence" / record).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
