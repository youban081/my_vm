"""Prepare verified build tools and signed kernel source in project-local paths."""
import hashlib
import io
import json
import lzma
from pathlib import Path
import shutil
import subprocess
import tarfile
import tomllib
import urllib.request

from prepare_guest import verify_metadata

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache/minimal-kernel"


def download(url: str, path: Path, expected: str | None, limit: int) -> None:
    if path.exists() and (expected is None or hashlib.file_digest(path.open("rb"), "sha256").hexdigest() == expected):
        return
    temporary = path.with_suffix(path.suffix + ".part")
    digest = hashlib.sha256()
    total = 0
    with urllib.request.urlopen(url, timeout=60) as response, temporary.open("wb") as output:
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > limit:
                raise RuntimeError("download size limit exceeded")
            digest.update(chunk)
            output.write(chunk)
    if expected is not None and digest.hexdigest() != expected:
        raise RuntimeError("download checksum mismatch")
    temporary.replace(path)


def main() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    destination = ROOT / ".tools/native"
    destination.mkdir(parents=True, exist_ok=True)
    packages = json.loads((ROOT / "config/kernel-build-tools.json").read_text())
    tools_evidence = []
    for package in packages:
        verification = verify_metadata(package, "F6ECB3762474EDA9D21B7022871920D1991BC93C")
        url = "https://archive.ubuntu.com/ubuntu/" + package["filename"]
        archive = CACHE / Path(package["filename"]).name
        download(url, archive, package["sha256"], 8 * 1024 * 1024)
        content = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(archive)],
                                 capture_output=True, check=True, timeout=30).stdout
        with tarfile.open(fileobj=io.BytesIO(content)) as tar:
            tar.extractall(destination, filter="data")
        tools_evidence.append({**package, **verification, "url": url})
    with (ROOT / "config/minimal-kernel.toml").open("rb") as stream:
        config = tomllib.load(stream)
    compressed = CACHE / f"linux-{config['version']}.tar.xz"
    signature = CACHE / f"linux-{config['version']}.tar.sign"
    download(config["archive"], compressed, config["sha256"], 256 * 1024 * 1024)
    download(config["signature"], signature, None, 16384)
    keyring = CACHE / "keyring"
    keyring.mkdir(mode=0o700, exist_ok=True)
    # WKD is attempted only when the pinned key is not already available.
    listing = subprocess.run(["gpg", "--homedir", str(keyring), "--batch", "--with-colons", "--list-keys"],
                             capture_output=True, text=True, check=True)
    expected_key = config["allowed_signers"][0]
    key_url = "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x" + expected_key
    if expected_key not in listing.stdout:
        imported = subprocess.run(["gpg", "--homedir", str(keyring), "--batch", "--auto-key-locate", "clear,wkd",
                                   "--locate-keys", "gregkh@kernel.org"], capture_output=True, text=True, timeout=45)
        if imported.returncode:
            key_file = CACHE / "gregkh-ubuntu.asc"
            download(key_url, key_file, None, 2 * 1024 * 1024)
            shown = subprocess.run(["gpg", "--batch", "--show-keys", "--with-colons", str(key_file)],
                                   capture_output=True, text=True, check=True)
            fingerprints = [line.split(":")[9] for line in shown.stdout.splitlines() if line.startswith("fpr:")]
            if not fingerprints or fingerprints[0] != expected_key:
                raise RuntimeError("kernel public key fingerprint mismatch")
            subprocess.run(["gpg", "--homedir", str(keyring), "--batch", "--import-options", "import-minimal",
                            "--import", str(key_file)], check=True, capture_output=True)
    process = subprocess.Popen(["gpg", "--homedir", str(keyring), "--batch", "--status-fd", "1", "--verify",
                                str(signature), "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    tar_digest = hashlib.sha256()
    if process.stdin is None:
        raise RuntimeError("missing signature verification input")
    with lzma.open(compressed, "rb") as stream:
        while chunk := stream.read(1024 * 1024):
            tar_digest.update(chunk)
            process.stdin.write(chunk)
    process.stdin.close()
    process.stdin = None
    stdout, stderr = process.communicate(timeout=60)
    status_text, log_text = stdout.decode(), stderr.decode()
    if process.returncode or any(token in status_text for token in ("BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG", "KEYREVOKED")):
        raise RuntimeError("kernel signature verification failed: " + log_text)
    signatures = [line.split() for line in status_text.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    if not any(parts[2] in config["allowed_signers"] or parts[-1] in config["allowed_signers"] for parts in signatures):
        raise RuntimeError("kernel archive signer not in reviewed kernel.org fingerprint list")
    source_dir = CACHE / f"linux-{config['version']}"
    if not source_dir.exists():
        with tarfile.open(compressed, mode="r|xz", stream=True) as tar:
            tar.extractall(CACHE, filter="data")
    evidence = {"kernel": config, "signature_status": status_text,
                "signature_log": log_text, "tools": tools_evidence,
                "source_directory": str(source_dir), "source_tar_sha256": tar_digest.hexdigest(), "key_fingerprint": expected_key, "fallback_key_url": key_url}
    (ROOT / "docs/evidence/minimal-kernel-provenance.json").write_text(json.dumps(evidence, indent=2) + "\n")
    subprocess.run(["gpgconf", "--homedir", str(keyring), "--kill", "dirmngr"], check=False, capture_output=True)
    print("Verified kernel source:", source_dir)
    print("Verified project-local build tools:", destination)


if __name__ == "__main__":
    main()
