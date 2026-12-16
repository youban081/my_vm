"""Verify Ubuntu's signed metadata before downloading fixed harmless fixtures.

Does not install packages, run maintainer scripts, or execute guest binaries.
"""
import hashlib
import gzip
import io
import json
from pathlib import Path
import stat
import subprocess
import tarfile
import tomllib
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
APT_LISTS = Path("/var/lib/apt/lists")
KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_metadata(package: dict, fingerprint: str) -> dict:
    prefix = f"kr.archive.ubuntu.com_ubuntu_dists_{package['suite']}"
    release = APT_LISTS / (prefix + "_InRelease")
    index = APT_LISTS / (prefix + "_main_binary-amd64_Packages")
    result = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", str(KEYRING), str(release)],
                            capture_output=True, text=True, timeout=30, check=True)
    if f"[GNUPG:] VALIDSIG {fingerprint} " not in result.stdout:
        raise RuntimeError("unexpected Ubuntu archive signer")
    lines = release.read_text().split("SHA256:\n", 1)[1].splitlines()
    fields = next(line.split() for line in lines if line.endswith(" main/binary-amd64/Packages"))
    content = index.read_bytes()
    if sha256(content) != fields[0] or len(content) != int(fields[1]):
        raise RuntimeError("signed Packages hash/size mismatch")
    entries = [dict(line.split(": ", 1) for line in entry.splitlines()
                    if ": " in line and not line.startswith(" "))
               for entry in content.decode().split("\n\n")]
    record = next(item for item in entries if item.get("Package") == package["name"]
                  and item.get("Version") == package["version"])
    if record["SHA256"] != package["sha256"] or record["Filename"] != package["filename"]:
        raise RuntimeError("pinned package differs from signed index")
    return {"suite": package["suite"], "inrelease_sha256": sha256(release.read_bytes()),
            "packages_sha256": fields[0], "signer": fingerprint,
            "signature_status": result.stdout, "signature_log": result.stderr}


def newc(entries: list[tuple[str, int, bytes, int, int]]) -> bytes:
    """Deterministic initramfs: root-owned, no timestamps, fixed inode ordering."""
    result = bytearray()
    for inode, (name, mode, content, major, minor) in enumerate(
            [*entries, ("TRAILER!!!", 0, b"", 0, 0)], 1):
        encoded = name.encode() + b"\0"
        fields = (inode, mode, 0, 0, 1, 0, len(content), 0, 0, major, minor, len(encoded), 0)
        result += b"070701" + "".join(f"{field:08x}" for field in fields).encode()
        result += encoded
        result += b"\0" * (-len(result) % 4)
        result += content
        result += b"\0" * (-len(result) % 4)
    result += b"\0" * (-len(result) % 512)
    return bytes(result)


def main() -> None:
    with (ROOT / "config/guest-sources.toml").open("rb") as stream:
        config = tomllib.load(stream)
    cache = ROOT / ".cache/guest-downloads"
    output = ROOT / "guest/minimal-linux/artifacts"
    cache.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=True)
    evidence = []
    for package in config["packages"]:
        # Verify provenance before opening a download connection.
        verification = verify_metadata(package, config["archive_key_fingerprint"])
        url = config["archive"] + package["filename"]
        target = cache / Path(package["filename"]).name
        if not target.exists():
            with urllib.request.urlopen(url, timeout=60) as response:
                content = response.read(32 * 1024 * 1024 + 1)
            if len(content) > 32 * 1024 * 1024 or sha256(content) != package["sha256"]:
                raise RuntimeError("download size or SHA-256 mismatch")
            target.write_bytes(content)
        if sha256(target.read_bytes()) != package["sha256"]:
            raise RuntimeError("cached package SHA-256 mismatch")
        archive = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(target)],
                                 capture_output=True, timeout=60, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            try:
                member = tar.getmember(package["member"])
            except KeyError:
                # usrmerge packages may place BusyBox under /usr/bin.
                if package["output"] != "busybox":
                    raise
                member = tar.getmember("./usr/bin/busybox")
            if not member.isfile() or member.size > 32 * 1024 * 1024:
                raise RuntimeError("unexpected package member")
            stream = tar.extractfile(member)
            if stream is None:
                raise RuntimeError("missing fixture")
            content = stream.read()
        (output / package["output"]).write_bytes(content)
        evidence.append({**verification, "package": package["name"], "version": package["version"],
                         "url": url, "sha256": package["sha256"], "member": member.name,
                         "member_sha256": sha256(content)})
    initramfs = newc([
        ("bin", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("dev", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("proc", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
        ("bin/busybox", stat.S_IFREG | 0o755, (output / "busybox").read_bytes(), 0, 0),
        ("init", stat.S_IFREG | 0o755, (ROOT / "guest/minimal-linux/init").read_bytes(), 0, 0),
    ])
    (output / "initramfs.cpio").write_bytes(initramfs)
    (output / "initramfs.cpio.gz").write_bytes(gzip.compress(initramfs, compresslevel=9, mtime=0))
    hashes = {name: sha256((output / name).read_bytes()) for name in ("vmlinuz", "initramfs.cpio.gz")}
    (ROOT / "guest/minimal-linux/manifest.json").write_text(json.dumps(hashes, indent=2) + "\n")
    (ROOT / "crates/backend-kvm/src/fixture_hashes.rs").write_text(
        '// Generated by tools/prepare_guest.py after Ubuntu signature/hash verification.\n'
        + f'pub const KERNEL_SHA256: &str = "{hashes["vmlinuz"]}";\n'
        + f'pub const INITRAMFS_SHA256: &str = "{hashes["initramfs.cpio.gz"]}";\n'
        + 'pub const DEFAULT_RAM_MIB: u32 = 128;\n')
    (ROOT / "docs/evidence/guest-provenance.latest.json").write_text(
        json.dumps({"packages": evidence, "fixtures": hashes}, indent=2) + "\n")
    print(json.dumps(hashes, indent=2))


if __name__ == "__main__":
    main()
