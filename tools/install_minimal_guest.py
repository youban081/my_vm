"""Bundle the verified tiny-kernel build and authenticated BusyBox, no guest execution."""
import gzip
import hashlib
import json
from pathlib import Path
import stat
import struct

from prepare_guest import newc

ROOT = Path(__file__).resolve().parents[1]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    build = json.loads((ROOT / "docs/evidence/minimal-kernel-build.json").read_text())
    kernel = Path(build["kernel_path"]).read_bytes()
    if digest(kernel) != build["kernel_sha256"]:
        raise RuntimeError("kernel output changed since recorded build")
    configuration = Path(build["configuration_path"]).read_bytes()
    if digest(configuration) != build["configuration_sha256"]:
        raise RuntimeError("kernel configuration changed")
    original = json.loads((ROOT / "docs/evidence/stage2-guest-provenance.json").read_text())
    package = next(p for p in original["packages"] if p["package"] == "busybox-static")
    output = ROOT / "guest/minimal-linux/artifacts"
    busybox_path = output / "busybox"
    if not busybox_path.exists():
        busybox_path = ROOT / ".cache/minimal-kernel/compatibility-inputs/busybox"
    busybox = busybox_path.read_bytes()
    if digest(busybox) != package["member_sha256"]:
        raise RuntimeError("BusyBox differs from the signature/hash-verified package member")
    init = (ROOT / "guest/minimal-linux/init").read_bytes()
    archive = newc([
        ("bin", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("dev", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("proc", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
        ("bin/busybox", stat.S_IFREG | 0o755, busybox, 0, 0),
        ("init", stat.S_IFREG | 0o755, init, 0, 0),
    ])
    initrd = gzip.compress(archive, compresslevel=9, mtime=0)
    init_size = struct.unpack_from("<I", kernel, 0x260)[0]
    if init_size + 2 * 1024 * 1024 + len(initrd) >= 16 * 1024 * 1024:
        raise RuntimeError("kernel/initrd require more than proposed 16MiB layout")
    (output / "vmlinuz").write_bytes(kernel)
    (output / "initramfs.cpio.gz").write_bytes(initrd)
    hashes = {"vmlinuz": digest(kernel), "initramfs.cpio.gz": digest(initrd)}
    (ROOT / "guest/minimal-linux/manifest.json").write_text(json.dumps(hashes, indent=2) + "\n")
    (ROOT / "crates/backend-kvm/src/fixture_hashes.rs").write_text(
        "// Generated from a signature-verified kernel and authenticated BusyBox.\n"
        + f'pub const KERNEL_SHA256: &str = "{hashes["vmlinuz"]}";\n'
        + f'pub const INITRAMFS_SHA256: &str = "{hashes["initramfs.cpio.gz"]}";\n'
        + "pub const DEFAULT_RAM_MIB: u32 = 16;\n")
    result = {"profile": "linux-6.18.68-minimal", "default_ram_mib": 16,
              "kernel_bytes": len(kernel), "initrd_bytes": len(initrd),
              "initrd_uncompressed_bytes": len(archive), "kernel_init_size": init_size,
              "init_source_sha256": digest(init), "fixtures": hashes,
              "busybox_source": package["url"], "busybox_sha256": digest(busybox)}
    (ROOT / "docs/evidence/minimal-guest-bundle.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
