"""Install a reviewed official uv release locally; never execute a remote script."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.13.15"
URL = f"https://github.com/astral-sh/uv/releases/download/{VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz"
SHA256 = "0bfe1e1319fcf977189b2cae1e39de6525f9412714a580b5c6d209d03e7dceab"


def main() -> None:
    with urllib.request.urlopen(URL, timeout=60) as response:
        data = response.read(40 * 1024 * 1024 + 1)
    if len(data) > 40 * 1024 * 1024:
        raise RuntimeError("release archive exceeds size limit")
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise RuntimeError("SHA-256 mismatch; installation refused")
    destination = ROOT / ".tools/bin"
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for name in ("uv", "uvx"):
            member = archive.getmember(f"uv-x86_64-unknown-linux-gnu/{name}")
            if not member.isfile() or member.size > 100 * 1024 * 1024:
                raise RuntimeError("unexpected archive member")
            stream = archive.extractfile(member)
            if stream is None:
                raise RuntimeError("missing binary")
            target = destination / name
            target.write_bytes(stream.read())
            target.chmod(0o755)
    evidence = {"tool": "uv", "version": VERSION, "source": URL,
                "sha256": SHA256, "verification": "matched official GitHub release asset digest",
                "signature": "not independently verified; digest is from the same distribution authority"}
    (ROOT / "docs/evidence/uv-install.json").write_text(
        json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(f"Installed verified uv {VERSION} in {destination}")


if __name__ == "__main__":
    main()
